use std::fs;

use serde_json::json;

use super::*;
use crate::data::Owner;
use crate::oplock::{Action, OpStatus};
use crate::package::{MINIMUM_VERSION, PackageInfo, UnsupportedReason};
use crate::pkgtest::{H, enter_gate, read_byte};

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(f).await.unwrap()
}

async fn gated_upgrade(h: &H, on_fetched: impl FnOnce(&H)) -> Result<(), Failure> {
    let (started, _done, mut gate) = h.fx.hold_fetch();
    let pm = h.pm.clone();
    let op = tokio::task::spawn_blocking(move || pm.upgrade());
    let started = tokio::task::spawn_blocking(move || read_byte(started));
    assert_eq!(started.await.unwrap(), b'x');
    on_fetched(h);
    enter_gate(&mut gate);
    op.await.unwrap()
}

async fn assert_upgrade_failed_cleanly(h: &H, needle: &str) {
    h.assert_control("0.11.0-1");
    h.assert_awgm_stopped();
    h.assert_config("conf: user\n");
    h.wait_events("upgrade-started", 1).await;
    h.wait_events("upgrade", 1).await;
    assert!(h.lock.status().error.as_deref().unwrap().contains(needle));
}

async fn assert_cleanup_error(h: &H, err: &Failure) {
    assert_eq!((err.status, err.code.as_str()), (500, "internal"));
    assert!(err.message.contains("удаление пакета завершено"), "{err:?}");
    h.assert_pkg_absent();
    h.assert_config("conf: user\n");
    h.wait_events("uninstall-started", 1).await;
    h.wait_events("uninstall", 1).await;
    assert!(h.lock.status().error.as_deref().unwrap().contains("удаление пакета завершено"));
}

// B42/B33: принятие видно по 202 и статусу busy/action, второй запрос получает
// busy; инвалидации во время операции OpLock откладывает до конца (busy=false),
// затем уходят `*-started` и итог действия.
#[tokio::test]
async fn b42_acceptance_is_observable_and_invalidation_is_deferred() {
    let h = H::new("accept-events", None, None, Owner::User).await;
    let (started, _done, mut gate) = h.fx.hold_fetch();
    let finished = h.wait_event("install");
    let pm = h.pm.clone();
    let accepted = tokio::task::spawn_blocking(move || pm.start_install());
    let started = tokio::task::spawn_blocking(move || read_byte(started));
    assert_eq!(started.await.unwrap(), b'x');
    assert_eq!(accepted.await.unwrap(), Ok(()));
    assert_eq!(h.events("install-started"), 0, "инвалидация отложена до конца операции");
    assert_eq!(h.events("install"), 0);
    assert_eq!(
        h.lock.status(),
        OpStatus { busy: true, action: Some(Action::Install), error: None }
    );
    let pm = h.pm.clone();
    let busy = tokio::task::spawn_blocking(move || pm.start_install()).await.unwrap();
    assert_eq!(busy.unwrap_err().code, "firc.busy");
    assert_eq!(h.events("install-started"), 0);
    assert!(!h.fx.has_mark(), "маршрутизация не тронута во время загрузки");

    enter_gate(&mut gate);
    finished.await.unwrap();
    h.wait_events("install-started", 1).await;
    assert_eq!(h.events("install-started"), 1);
    assert_eq!(h.events("install"), 1);
    assert_eq!(h.lock.status(), OpStatus::default());
    assert!(h.fx.has_mark());
    assert_eq!(h.manager.owner(), Owner::Awgm);
}

// B42/B31: отказ до принятия (нет загрузчика, пакет уже установлен) не
// публикует события и не трогает систему.
#[tokio::test]
async fn b42_precheck_refusals_publish_nothing_and_touch_nothing() {
    let h = H::new_without_fetch("refuse-fetch", None, None, Owner::User).await;
    let err = { let pm = h.pm.clone(); blocking(move || pm.install()) }.await.unwrap_err();
    assert_eq!((err.status, err.code.as_str()), (409, "firc.not_ready"));
    assert!(err.message.contains("AWGM_FETCH"), "{err:?}");
    h.assert_refused_clean("install").await;
    assert!(!h.fx.has_mark());
    assert_eq!(h.manager.owner(), Owner::User);
    assert!(h.manager.snapshot().last_error.is_none());
    h.assert_pkg_absent();
    assert!(!h.lock.status().busy);
    assert!(h.lock.status().error.is_some());

    let h = H::new("refuse-installed", Some("firc"), Some("0.10.0-1"), Owner::User).await;
    let err = { let pm = h.pm.clone(); blocking(move || pm.install()) }.await.unwrap_err();
    assert_eq!((err.status, err.code.as_str()), (409, "firc.not_ready"));
    assert!(err.message.contains("уже установлен"), "{err:?}");
    h.assert_refused_clean("install").await;
    assert!(!h.fx.has_mark());
    assert_eq!(h.manager.owner(), Owner::User);
    h.assert_control("0.10.0-1");
}

// B31/B27: ошибка записи метки до opkg оставляет владельца/пакет прежними,
// команда install/remove не зовётся, ошибка видна и опубликована.
#[tokio::test]
async fn b31_flag_write_failure_refuses_before_package_change() {
    let h = H::new("flag-inst-fail", None, None, Owner::User).await;
    fs::create_dir_all(h.fx.root.join("opt/etc/firc/disabled")).unwrap();
    let err = { let pm = h.pm.clone(); blocking(move || pm.install()) }.await.unwrap_err();
    assert_eq!(err.status, 500);
    assert!(err.message.contains("метка"), "{err:?}");
    assert!(h.fx.opkg_calls().iter().all(|c| !c.starts_with("args:install")));
    h.assert_pkg_absent();
    assert_eq!(h.manager.owner(), Owner::User);
    assert!(h.fx.s99_calls().is_empty());
    h.wait_events("install-started", 1).await;
    h.wait_events("install", 1).await;
    assert!(h.lock.status().error.as_deref().unwrap().contains("метка"));

    let h = H::new("flag-un-fail", None, Some("0.10.0-1"), Owner::Awgm).await;
    fs::remove_file(h.fx.root.join("opt/etc/firc/disabled")).unwrap();
    fs::create_dir_all(h.fx.root.join("opt/etc/firc/disabled")).unwrap();
    let err = { let pm = h.pm.clone(); blocking(move || pm.uninstall()) }.await.unwrap_err();
    assert_eq!(err.status, 500);
    assert!(err.message.contains("метка"), "{err:?}");
    assert!(h.fx.opkg_calls().is_empty());
    h.assert_control("0.10.0-1");
    assert_eq!(h.manager.owner(), Owner::Awgm);
    h.wait_events("uninstall-started", 1).await;
    h.wait_events("uninstall", 1).await;
    assert!(h.lock.status().error.as_deref().unwrap().contains("метка"));
}

// B32/B31: ошибка записи владельца до opkg возвращает снятую метку, не меняет
// пакет/процесс и оставляет ошибку в статусе.
#[tokio::test]
async fn b31_owner_write_failure_rolls_back_flag_before_package_change() {
    let h = H::new("owner-inst-fail", None, None, Owner::User).await;
    fs::create_dir_all(h.fx.d.join("data/firc.json.part/block")).unwrap();
    let err = { let pm = h.pm.clone(); blocking(move || pm.install()) }.await.unwrap_err();
    assert_eq!(err.status, 500);
    assert!(err.message.contains("os error") || err.message.contains("directory"), "{err:?}");
    assert!(!h.fx.has_mark(), "метка должна быть снята откатом");
    assert_eq!(h.manager.owner(), Owner::User);
    assert!(h.fx.opkg_calls().iter().all(|c| !c.starts_with("args:install")));
    h.assert_pkg_absent();
    assert!(h.fx.pids("fircd.pids").is_empty());
    h.wait_events("install-started", 1).await;
    h.wait_events("install", 1).await;
    assert!(h.lock.status().error.as_deref().unwrap().contains("os error"));
}

// B31/B27: после успешного opkg установка неверной версии — ошибка, новая
// версия не запускается, метка и владелец AWGM остаются.
#[tokio::test]
async fn b31_install_wrong_version_is_error_and_stays_stopped() {
    let h = H::new("inst-wrong", None, None, Owner::User).await;
    h.fx.write("opkg.install-version", "0.10.5-1");
    let err = { let pm = h.pm.clone(); blocking(move || pm.install()) }.await.unwrap_err();
    assert_eq!((err.status, err.code.as_str()), (502, "firc.package_failed"));
    assert!(err.message.contains("0.10.5-1"), "{err:?}");
    assert!(err.message.contains("ожидалась 0.10.0-1"), "{err:?}");
    h.assert_control("0.10.5-1");
    h.assert_awgm_stopped();
    h.wait_events("install-started", 1).await;
    h.wait_events("install", 1).await;
    assert!(h.lock.status().error.as_deref().unwrap().contains("0.10.5-1"));
}

// B27/B31: успешное удаление пакета, но сбой снятия метки или записи
// владельца — пакет уже снят, ошибка явная; конфигурация цела.
#[tokio::test]
async fn b27_uninstall_ownership_cleanup_failure_is_explicit_after_package_gone() {
    let h = H::new("un-flag-clean-fail", None, Some("0.10.0-1"), Owner::Awgm).await;
    h.fx.mark("opkg.remove-mark-dir");
    let err = { let pm = h.pm.clone(); blocking(move || pm.uninstall()) }.await.unwrap_err();
    assert_cleanup_error(&h, &err).await;
    assert_eq!(h.manager.owner(), Owner::User);
    assert!(h.fx.root.join("opt/etc/firc/disabled").is_dir());

    let h = H::new("un-owner-clean-fail", None, Some("0.10.0-1"), Owner::Awgm).await;
    fs::create_dir_all(h.fx.d.join("data/firc.json.part/block")).unwrap();
    let err = { let pm = h.pm.clone(); blocking(move || pm.uninstall()) }.await.unwrap_err();
    assert_cleanup_error(&h, &err).await;
    assert_eq!(h.manager.owner(), Owner::Awgm);
    assert!(!h.fx.has_mark());
}

// B27: opkg remove с ошибкой, но пакет уже снят, и сбой приведения владельца —
// ошибка opkg сохраняется вместе с ошибкой очистки, владелец не притворяется user.
#[tokio::test]
async fn b27_uninstall_gone_with_opkg_error_keeps_both_error_and_owner_failure() {
    let h = H::new("un-gone-clean-fail", None, Some("0.10.0-1"), Owner::Awgm).await;
    h.fx.mark("opkg.remove-gone-exit1");
    fs::create_dir_all(h.fx.d.join("data/firc.json.part/block")).unwrap();
    let err = { let pm = h.pm.clone(); blocking(move || pm.uninstall()) }.await.unwrap_err();
    assert_eq!((err.status, err.code.as_str()), (502, "firc.package_failed"));
    assert!(err.message.contains("remove gone but failed"), "{err:?}");
    assert!(err.message.contains("удаление пакета завершено"), "{err:?}");
    h.assert_pkg_absent();
    assert_eq!(h.manager.owner(), Owner::Awgm);
    assert!(!h.fx.has_mark());
    h.wait_events("uninstall-started", 1).await;
    h.wait_events("uninstall", 1).await;
    assert!(h.lock.status().error.as_deref().unwrap().contains("remove gone but failed"));
}

// B31/B42: потеря связи с ядром после успешной установки пакета — не ложный
// успех: новая версия не запущена, ошибка ядра в статусе и событии.
#[tokio::test]
async fn b31_upgrade_core_loss_after_package_change_is_explicit_error() {
    let h = H::new("upg-core-loss", Some("firc"), Some("0.10.0-1"), Owner::Awgm).await;
    h.publish_update("0.11.0-1");
    h.restore_running().await;
    let err = gated_upgrade(&h, |h| {
        h.fake.rule(
            "GET",
            "/exclusive",
            503,
            json!({"code": "unavailable", "message": "ядро недоступно: связь потеряна"}),
        );
    })
    .await
    .unwrap_err();
    assert_eq!((err.status, err.code.as_str()), (503, "unavailable"));
    assert!(err.message.contains("ядро недоступно"), "{err:?}");
    assert_upgrade_failed_cleanly(&h, "ядро недоступно").await;
}

// B31/B37: после успешного обновления право FIRC не у него — ошибка firc.not_enabled,
// процесс остановлен, пакет новый, метка и владелец AWGM сохранены.
#[tokio::test]
async fn b31_upgrade_success_without_right_reports_error_and_stays_stopped() {
    let h = H::new("upg-right-lost", Some("firc"), Some("0.10.0-1"), Owner::Awgm).await;
    h.publish_update("0.11.0-1");
    h.restore_running().await;
    let err = gated_upgrade(&h, |h| {
        h.fake.rule("GET", "/exclusive", 200, json!({"group": "routing", "holder": "singbox"}));
    })
    .await
    .unwrap_err();
    assert_eq!((err.status, err.code.as_str()), (409, "firc.not_enabled"));
    assert_upgrade_failed_cleanly(&h, "fircd не восстановлен").await;
}

// B31: старая версия ниже минимальной — тоже установленная старая версия
// (сравнение для восстановления при сбое обновления).
#[test]
fn b31_version_matches_ready_and_below_minimum_only() {
    let below = PackageInfo::Unsupported(UnsupportedReason::VersionBelowMinimum {
        version: "0.9.3-1".to_owned(),
        minimum: MINIMUM_VERSION.to_owned(),
    });
    assert!(version_matches(&below, Some("0.9.3-1")));
    assert!(!version_matches(&below, Some("0.9.3-2")));
    assert!(!version_matches(&below, None));
    let ready = PackageInfo::Ready { version: "0.10.0-1".to_owned() };
    assert!(version_matches(&ready, Some("0.10.0-1")));
    assert!(!version_matches(&ready, None));
    let binary = PackageInfo::Unsupported(UnsupportedReason::BinaryWithoutPackage {
        path: "/opt/bin/fircd".into(),
    });
    assert!(!version_matches(&binary, Some("")));
    assert!(!version_matches(&PackageInfo::Absent, Some("0.10.0-1")));
}

// B37/B31: обновление при остановленном старом fircd не поднимает его после
// успеха, даже если право FIRC у группы; метка и владелец AWGM остаются.
#[tokio::test]
async fn b31_upgrade_stopped_stays_stopped_after_success() {
    let h = H::new("upg-stopped", Some("firc"), Some("0.10.0-1"), Owner::Awgm).await;
    h.publish_update("0.11.0-1");
    let pm = h.pm.clone();
    assert_eq!(blocking(move || pm.upgrade()).await, Ok(()));
    h.assert_control("0.11.0-1");
    assert!(!h.manager.running());
    assert!(h.fx.pids("fircd.pids").is_empty(), "остановленный процесс не поднимается");
    assert!(h.fx.has_mark());
    assert_eq!(h.manager.owner(), Owner::Awgm);
    assert_eq!(h.lock.status(), OpStatus::default());
}

// B27/B31: opkg remove с кодом 0, но пакет остался — ошибка, метка и владелец
// AWGM сохранены, пакет не считается снятым.
#[tokio::test]
async fn b31_uninstall_noop_is_error_and_keeps_package() {
    let h = H::new("un-noop", None, Some("0.10.0-1"), Owner::Awgm).await;
    h.fx.mark("opkg.remove-noop");
    let err = { let pm = h.pm.clone(); blocking(move || pm.uninstall()) }.await.unwrap_err();
    assert_eq!((err.status, err.code.as_str()), (502, "firc.package_failed"));
    assert!(err.message.contains("пакет firc остался"), "{err:?}");
    h.assert_control("0.10.0-1");
    assert!(h.fx.has_mark());
    assert_eq!(h.manager.owner(), Owner::Awgm);
    h.wait_events("uninstall-started", 1).await;
    h.wait_events("uninstall", 1).await;
    assert!(h.lock.status().error.as_deref().unwrap().contains("пакет firc остался"));
}

// B27/B31: частичное удаление (prerm снял метку, opkg вышел с ошибкой, пакет
// остался бинарём без control) возвращает метку и владельца AWGM, ошибка видна.
#[tokio::test]
async fn b27_uninstall_partial_remove_keeps_mark_and_owner() {
    let h = H::new("un-partial", None, Some("0.10.0-1"), Owner::Awgm).await;
    h.fx.mark("opkg.remove-partial");
    let err = { let pm = h.pm.clone(); blocking(move || pm.uninstall()) }.await.unwrap_err();
    assert_eq!((err.status, err.code.as_str()), (502, "firc.package_failed"));
    assert!(err.message.contains("partial remove"), "{err:?}");
    h.assert_pkg_absent();
    assert!(h.fx.has_mark(), "метка восстановлена после частичного удаления");
    assert_eq!(h.manager.owner(), Owner::Awgm);
    h.wait_events("uninstall-started", 1).await;
    h.wait_events("uninstall", 1).await;
    assert!(h.lock.status().error.as_deref().unwrap().contains("partial remove"));
}

// B27/B33: удаление при работающем принадлежащем fircd отклоняется до команд,
// даже если право группы уже не у FIRC.
#[tokio::test]
async fn b27_uninstall_refused_while_owned_process_running_without_right() {
    let h = H::new("un-running", Some("firc"), Some("0.10.0-1"), Owner::Awgm).await;
    h.restore_running().await;
    h.fake.rule("GET", "/exclusive", 200, json!({"group": "routing"}));
    let err = { let pm = h.pm.clone(); blocking(move || pm.uninstall()) }.await.unwrap_err();
    assert_eq!((err.status, err.code.as_str()), (409, "firc.active"));
    assert!(h.fx.opkg_calls().is_empty());
    assert!(h.fx.fetch_calls().is_empty());
    assert!(h.fx.s99_calls().is_empty());
    assert!(h.manager.running());
    h.assert_control("0.10.0-1");
    assert_eq!(h.manager.owner(), Owner::Awgm);
    assert!(h.fx.has_mark());
    h.sync_events().await;
    assert_eq!(h.events("uninstall-started"), 0);
    assert_eq!(h.events("uninstall"), 0);
}

// B31: сбой opkg при остановленном старом fircd не поднимает его — только
// работавший до операции процесс восстанавливается.
#[tokio::test]
async fn b31_upgrade_failure_does_not_start_stopped_old() {
    let h = H::new("upg-fail-stopped", Some("firc"), Some("0.10.0-1"), Owner::Awgm).await;
    h.publish_update("0.11.0-1");
    h.fx.write("opkg.install-fail", "boom");
    let err = { let pm = h.pm.clone(); blocking(move || pm.upgrade()) }.await.unwrap_err();
    assert!(err.message.contains("boom"), "{err:?}");
    h.assert_control("0.10.0-1");
    assert!(!h.manager.running());
    assert!(h.fx.pids("fircd.pids").is_empty(), "остановленный старый процесс не поднимается");
    assert!(h.fx.has_mark());
    assert_eq!(h.manager.owner(), Owner::Awgm);
    h.wait_events("upgrade-started", 1).await;
    h.wait_events("upgrade", 1).await;
}

// B27/B42: недоступность ядра при проверке права перед удалением — отказ 503
// до команд, без событий, метка/владелец/пакет прежние.
#[tokio::test]
async fn b27_uninstall_core_unavailable_refuses_without_commands() {
    let h = H::new("un-core-down", None, Some("0.10.0-1"), Owner::Awgm).await;
    h.fake.rule(
        "GET",
        "/exclusive",
        503,
        json!({"code": "unavailable", "message": "ядро недоступно"}),
    );
    let err = { let pm = h.pm.clone(); blocking(move || pm.uninstall()) }.await.unwrap_err();
    assert_eq!((err.status, err.code.as_str()), (503, "unavailable"));
    assert!(err.message.contains("ядро недоступно"), "{err:?}");
    assert!(h.fx.opkg_calls().is_empty());
    assert!(h.fx.fetch_calls().is_empty());
    assert!(h.fx.s99_calls().is_empty());
    assert!(h.fx.has_mark());
    assert_eq!(h.manager.owner(), Owner::Awgm);
    h.assert_control("0.10.0-1");
    h.sync_events().await;
    assert_eq!(h.events("uninstall-started"), 0);
    assert_eq!(h.events("uninstall"), 0);
}
