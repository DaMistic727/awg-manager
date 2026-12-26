use super::*;
use std::fs;
use std::sync::Arc;

use crate::data::Owner;
use crate::oplock::{Action, OpStatus};
use crate::pkgtest::{H, enter_gate, read_byte};

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(f).await.unwrap()
}

// B31/B32: установка из панели при отсутствии пакета ставит метку до opkg, делает
// владельцем AWGM, postinst/S99 не поднимают отдельный демон; при праве FIRC
// запускается принадлежащий процесс, конфигурация с Default сохраняется.
#[tokio::test]
async fn b31_install_absent_sets_flag_owner_and_starts_when_selected() {
    let h = H::new("inst-selected", Some("firc"), None, Owner::User).await;
    let pm = h.pm.clone();
    let result = blocking(move || pm.install()).await;
    assert_eq!(result, Ok(()), "{result:?}");
    assert!(h.fx.has_mark());
    assert_eq!(
        h.fx.root_read("opt/lib/opkg/info/firc.control"),
        "Package: firc\nVersion: 0.10.0-1\n"
    );
    assert_eq!(h.manager.owner(), Owner::Awgm);
    assert!(h.manager.running());
    assert!(h.fx.s99_calls().iter().any(|c| c == "args:restart"), "{:?}", h.fx.s99_calls());
    assert!(fs::read_to_string(h.fx.d.join("s99.events")).unwrap_or_default().contains("disabled"));
    assert_eq!(h.lock.status(), OpStatus::default());
    let calls = h.fx.opkg_calls();
    assert_eq!(calls.len(), 3, "{calls:?}");
    assert_eq!(&calls[..2], ["args:update", "args:info firc"]);
    assert_eq!(calls[2], format!("args:install {}", h.fx.d.join("ipk/firc.ipk").display()));
    assert_eq!(h.fx.fetch_calls(), ["file"]);
    assert_eq!(h.fx.pids("standalone.pids").len(), 0);
    assert_eq!(h.fx.pids("fircd.pids").len(), 1);
    assert!(h.fx.root.join("opt/bin/fircd").exists());
    h.assert_config("conf: default\n");
    assert_eq!(fs::read_to_string(h.fx.d.join("data/firc.json")).unwrap().matches("awgm").count(), 1);
}

// B31/B32: без выбранного движка установка оставляет метку и процесс не поднимает.
#[tokio::test]
async fn b31_install_absent_without_right_stays_stopped() {
    let h = H::new("inst-off", None, None, Owner::User).await;
    let pm = h.pm.clone();
    assert_eq!(blocking(move || pm.install()).await, Ok(()));
    h.assert_awgm_stopped();
    assert!(h.fx.pids("fircd.pids").is_empty());
    assert!(h.fx.pids("standalone.pids").is_empty());
    assert_eq!(h.lock.status(), OpStatus::default());
}

// B31/B33: при обновлении скачивание идёт при работающем старом fircd; только после
// подготовки метка/остановка/opkg и запуск нового; один замок на всю операцию.
#[tokio::test]
async fn b31_upgrade_does_not_stop_routing_while_downloading() {
    let h = H::new("upg-running", Some("firc"), Some("0.10.0-1"), Owner::Awgm).await;
    h.publish_update("0.11.0-1");
    h.restore_running().await;
    assert!(h.manager.running());
    let old_pid = h.fx.pids("fircd.pids")[0];

    let (started, _done, mut gate) = h.fx.hold_fetch();
    let pm = h.pm.clone();
    let mut op = tokio::task::spawn_blocking(move || pm.upgrade());
    let byte = blocking(move || read_byte(started)).await;
    assert_eq!(byte, b'x');
    // Загрузка идёт — старый fircd работает, метка на месте, opkg install не звался.
    assert!(h.manager.running());
    assert!(h.fx.pids("fircd.pids").contains(&old_pid));
    assert!(h.fx.has_mark());
    assert!(!h.fx.opkg_calls().iter().any(|c| c.starts_with("args:install")));
    assert_eq!(h.lock.status(), OpStatus { busy: true, action: Some(Action::Upgrade), error: None });
    assert!(h.lock.begin(Action::Enable).is_none());
    assert_eq!(h.pm.start_install().unwrap_err().code, "firc.busy");
    h.assert_control("0.10.0-1");

    enter_gate(&mut gate);
    let result = (&mut op).await.unwrap();
    assert_eq!(result, Ok(()), "{result:?}");
    h.assert_control("0.11.0-1");
    assert!(h.manager.running());
    assert_eq!(h.fx.pids("fircd.pids").len(), 2);
    assert_ne!(h.fx.pids("fircd.pids")[1], old_pid);
    assert_eq!(h.lock.status(), OpStatus::default());
    h.wait_events("upgrade", 1).await;
    assert!(h.fx.seq().iter().any(|s| s == "fetch"));
    let install_pos = h.fx.seq().iter().position(|s| s.starts_with("opkg:install")).unwrap();
    let fetch_pos = h.fx.seq().iter().position(|s| s == "fetch").unwrap();
    let term_pos = h.fx.seq().iter().position(|s| s == "term").unwrap();
    assert!(fetch_pos < term_pos && term_pos < install_pos, "{:?}", h.fx.seq());
    assert!(!h.fx.seq().iter().any(|s| s.contains("--purge")));
    assert!(!h.fx.seq().iter().any(|s| s.contains("--release")));
}

// B31: сбой opkg при обновлении возвращает работавший старый fircd, ошибка остаётся
// в замке, метка не теряется.
#[tokio::test]
async fn b31_upgrade_failure_restores_running_old() {
    let h = H::new("upg-fail", Some("firc"), Some("0.10.0-1"), Owner::Awgm).await;
    h.publish_update("0.11.0-1");
    h.fx.mark("opkg.install-fail");
    h.restore_running().await;
    let pm = h.pm.clone();
    let result = blocking(move || pm.upgrade()).await;
    let error = result.unwrap_err();
    assert!(error.message.contains("install failed"), "{error:?}");
    assert!(error.message.contains("opkg install"), "{error:?}");
    h.assert_control("0.10.0-1");
    assert!(h.manager.running(), "старый fircd должен быть восстановлен");
    assert!(h.fx.has_mark());
    assert_eq!(h.manager.owner(), Owner::Awgm);
    let status = h.lock.status();
    assert!(!status.busy);
    assert!(status.error.as_deref().unwrap().contains("install failed"), "{status:?}");
    h.wait_events("upgrade", 1).await;
    assert_eq!(h.fx.pids("fircd.pids").len(), 2);
}

// B31: opkg с кодом 0, но без установки — отказ, старый fircd возвращён.
#[tokio::test]
async fn b31_upgrade_noop_is_error_and_restores_old() {
    let h = H::new("upg-noop", Some("firc"), Some("0.10.0-1"), Owner::Awgm).await;
    h.publish_update("0.11.0-1");
    h.fx.mark("opkg.install-noop");
    h.restore_running().await;
    let error = h.failed_upgrade().await;
    assert!(error.message.contains("ожидалась 0.11.0-1"), "{error:?}");
    assert!(h.manager.running());
    h.assert_control("0.10.0-1");
    assert!(h.lock.status().error.as_deref().unwrap().contains("0.11.0-1"));
}

// B31: частичный успех opkg (файлы и контрол уже новые, код ненулевой) — не
// запускать новую версию, оставить явную ошибку и остановленный процесс.
#[tokio::test]
async fn b31_upgrade_partial_success_leaves_stopped_with_error() {
    let h = H::new("upg-part", Some("firc"), Some("0.10.0-1"), Owner::Awgm).await;
    h.publish_update("0.11.0-1");
    h.fx.mark("opkg.fail-after");
    h.restore_running().await;
    let pm = h.pm.clone();
    let error = blocking(move || pm.upgrade()).await.unwrap_err();
    assert!(error.message.contains("install failed after files"), "{error:?}");
    h.assert_control("0.11.0-1");
    assert!(!h.manager.running(), "нельзя запускать недоустановленную новую версию");
    assert!(h.fx.has_mark());
    assert_eq!(h.manager.owner(), Owner::Awgm);
    assert_eq!(h.fx.pids("fircd.pids").len(), 1, "новый процесс не запускался");
    assert!(h.lock.status().error.as_deref().unwrap().contains("install failed after files"));
}

// B27/B32/B33: удаление пакета при неактивной FIRC; у владельца-пользователя
// метка/владелец не меняются, у AWGM — метка снимается и владелец возвращается;
// конфигурация остаётся; при праве FIRC удаление отклоняется до команд.
#[tokio::test]
async fn b27_uninstall_refused_active_and_keeps_config() {
    let h = H::new("un-user", None, Some("0.10.0-1"), Owner::User).await;
    let conf = h.conf();
    let pm = h.pm.clone();
    assert_eq!(blocking(move || pm.uninstall()).await, Ok(()));
    h.assert_pkg_absent();
    h.assert_config(&conf);
    assert_eq!(h.manager.owner(), Owner::User);
    assert!(!h.fx.has_mark());
    assert!(!h.fx.s99_calls().iter().any(|c| c == "args:start"));

    let h = H::new("un-active", Some("firc"), Some("0.10.0-1"), Owner::Awgm).await;
    let pm = h.pm.clone();
    let error = blocking(move || pm.uninstall()).await.unwrap_err();
    assert_eq!((error.status, error.code.as_str()), (409, "firc.active"));
    h.assert_refused_clean("uninstall").await;
    assert!(h.fx.s99_calls().is_empty());
    assert_eq!(h.manager.owner(), Owner::Awgm);
    assert!(h.fx.has_mark());
    h.assert_control("0.10.0-1");

    let h = H::new("un-ok", None, Some("0.10.0-1"), Owner::Awgm).await;
    h.fx.root_write("opt/var/lib/firc/rci-token", "secret");
    h.fx.root_write("opt/var/lib/firc/opkgtun", "tun");
    let conf = h.conf();
    let tunnels = h.fx.root_read("opt/etc/firc/tunnels.yaml");
    let pm = h.pm.clone();
    assert_eq!(blocking(move || pm.uninstall()).await, Ok(()));
    h.assert_pkg_absent();
    h.assert_config(&conf);
    assert_eq!(h.fx.root_read("opt/etc/firc/tunnels.yaml"), tunnels);
    assert!(!h.fx.root.join("opt/var/lib/firc/rci-token").exists());
    assert!(!h.fx.has_mark());
    assert_eq!(h.manager.owner(), Owner::User);
    assert_eq!(h.lock.status(), OpStatus::default());
    assert!(h.fx.opkg_calls().iter().any(|c| c == "args:remove firc"));
    assert!(h.fx.s99_calls().iter().any(|c| c == "args:stop"));
    assert!(!h.fx.s99_calls().iter().any(|c| c == "args:start"));
}

// B31/B27: сбой opkg remove оставляет пакет, метку у владельца AWGM и явную ошибку.
#[tokio::test]
async fn b31_uninstall_failure_keeps_package_mark_and_error() {
    let h = H::new("un-fail", None, Some("0.10.0-1"), Owner::Awgm).await;
    h.fx.mark("opkg.remove-fail");
    let pm = h.pm.clone();
    let error = blocking(move || pm.uninstall()).await.unwrap_err();
    assert!(error.message.contains("remove failed"), "{error:?}");
    h.assert_control("0.10.0-1");
    assert!(h.fx.has_mark());
    assert_eq!(h.manager.owner(), Owner::Awgm);
    assert!(h.lock.status().error.as_deref().unwrap().contains("remove failed"));
}

// B4/Q6/B42: проверка доступной версии — только чтение opkg info, без update и без
// изменения пакета/метки/процесса; ошибка остаётся в checkError.
#[tokio::test]
async fn b31_check_reads_latest_without_changes() {
    let h = H::new("check", None, Some("0.10.0-1"), Owner::Awgm).await;
    h.fx.published("0.11.0-1");
    let lock = h.lock.clone();
    let pm = h.pm.clone();
    let snap = blocking(move || {
        let guard = lock.begin(Action::Enable).expect("замок свободен");
        let snap = pm.check();
        assert_eq!(
            lock.status(),
            OpStatus { busy: true, action: Some(Action::Enable), error: None },
            "проверка не берёт OpLock"
        );
        drop(guard);
        snap
    })
    .await;
    assert_eq!(snap.latest_version.as_deref(), Some("0.11.0-1"));
    assert_eq!(snap.check_error, None);
    assert!(snap.update_available(Some("0.10.0-1")));
    assert!(!snap.update_available(Some("0.11.0-1")));
    assert_eq!(h.fx.opkg_calls(), ["args:info firc"]);
    assert!(h.fx.fetch_calls().is_empty());
    assert!(h.fx.has_mark());
    assert_eq!(h.manager.owner(), Owner::Awgm);
    h.wait_events("check", 1).await;

    h.fx.mark("opkg.info-fail");
    let pm = h.pm.clone();
    let snap = blocking(move || pm.check()).await;
    assert_eq!(snap.latest_version, None);
    assert!(snap.check_error.as_deref().unwrap().contains("info failed"));
    assert!(!snap.update_available(Some("0.10.0-1")));
    assert_eq!(h.pm.check_snapshot().check_error, snap.check_error);
    h.wait_events("check", 2).await;
}
// B31/B17/B33: сбой opkg при установке с отсутствующим пакетом оставляет метку и
// владельца AWGM, не поднимает процесс, пишет безопасный текст с [url] и
// инвалидацию; секрет ссылки ни в ошибке, ни в журнале не остаётся.
#[tokio::test]
async fn b31_install_failure_keeps_mark_owner_and_safe_error() {
    let h = H::new("inst-fail", Some("firc"), None, Owner::User).await;
    h.fx.write("opkg.install-fail", "boom https://h/x?secret=1");
    let pm = h.pm.clone();
    let (result, lines) = blocking(move || {
        let _ = awgm_proto::log::take_lines();
        let result = pm.install();
        (result, awgm_proto::log::take_lines())
    })
    .await;
    let error = result.unwrap_err();
    assert!(error.message.contains("boom [url]"), "{error:?}");
    assert!(!error.message.contains("secret"), "{error:?}");
    assert!(h.fx.has_mark());
    assert_eq!(h.manager.owner(), Owner::Awgm);
    assert!(!h.manager.running());
    h.assert_pkg_absent();
    assert!(h.fx.pids("fircd.pids").is_empty());
    assert_eq!(h.lock.status().error.as_deref(), Some(error.message.as_str()));
    h.wait_events("install", 1).await;
    assert!(lines.iter().any(|l| l.starts_with("E ") && l.contains("install:") && l.contains("boom [url]")), "{lines:?}");
    assert!(lines.iter().all(|l| !l.contains("secret")), "{lines:?}");
}

// B31: postinst/opkg упал после установки файлов — новая версия не запускается,
// метка и владелец AWGM остаются, ошибка видна в замке.
#[tokio::test]
async fn b31_install_partial_success_leaves_stopped_with_error() {
    let h = H::new("inst-part", Some("firc"), None, Owner::User).await;
    h.fx.mark("opkg.fail-after");
    let pm = h.pm.clone();
    let error = blocking(move || pm.install()).await.unwrap_err();
    assert!(error.message.contains("install failed after files"), "{error:?}");
    h.assert_control("0.10.0-1");
    h.assert_awgm_stopped();
    assert!(h.fx.pids("fircd.pids").is_empty());
    assert!(h.fx.pids("standalone.pids").is_empty());
    h.assert_config("conf: default\n");
    assert!(h.lock.status().error.as_deref().unwrap().contains("install failed after files"));
}

// B31/B33: один замок держится и на `opkg install`, и до восстановления fircd;
// старый процесс остановлен до opkg (его term раньше install), второй вызов busy.
#[tokio::test]
async fn b31_lock_held_through_opkg_and_restore() {
    let h = H::new("upg-lock", Some("firc"), Some("0.10.0-1"), Owner::Awgm).await;
    h.publish_update("0.11.0-1");
    h.restore_running().await;
    let old_pid = h.fx.pids("fircd.pids")[0];
    let (started, _done, mut gate) = h.fx.hold_install();
    let pm = h.pm.clone();
    let mut op = tokio::task::spawn_blocking(move || pm.upgrade());
    assert_eq!(blocking(move || read_byte(started)).await, b'x');
    assert!(h.fx.pids("fircd.pids").len() == 1);
    let terms = fs::read_to_string(h.fx.d.join("fircd.terms")).unwrap_or_default();
    assert!(terms.contains(&old_pid.to_string()), "{terms}");
    assert!(!h.manager.running(), "старый fircd остановлен до opkg");
    h.assert_control("0.10.0-1");
    assert_eq!(h.lock.status(), OpStatus { busy: true, action: Some(Action::Upgrade), error: None });
    assert!(h.lock.begin(Action::Enable).is_none());
    assert_eq!(h.pm.start_uninstall().unwrap_err().code, "firc.busy");
    assert_eq!(h.lock.status(), OpStatus { busy: true, action: Some(Action::Upgrade), error: None });
    assert_eq!(h.events("uninstall-started"), 0);
    enter_gate(&mut gate);
    assert_eq!((&mut op).await.unwrap(), Ok(()));
    h.assert_control("0.11.0-1");
    assert!(h.manager.running());
    assert_eq!(h.lock.status(), OpStatus::default());
    assert_eq!(h.fx.pids("standalone.pids").len(), 0);
    assert!(fs::read_to_string(h.fx.d.join("s99.events")).unwrap_or_default().contains("disabled"));
    h.wait_events("upgrade-started", 1).await;
}

// B27/B36/B41: хук удаления модуля возвращает FIRC пользователю, но не удаляет пакет,
// конфигурацию и туннели и не зовёт opkg/--purge.
#[tokio::test]
async fn b27_module_uninstall_keeps_package_and_configs() {
    let h = H::new("mod-uninst", Some("firc"), Some("0.10.0-1"), Owner::Awgm).await;
    let conf = h.fx.root_read("opt/etc/firc/firc.conf");
    let groups = h.fx.root_read("opt/etc/firc/groups.yaml");
    let tunnels = h.fx.root_read("opt/etc/firc/tunnels.yaml");
    let env = std::collections::HashMap::from([
        ("AWGM_CORE_SOCK", h.fx.d.join("c.sock").to_string_lossy().into_owned()),
        ("AWGM_MODULE_SOCK", h.fx.d.join("m.sock").to_string_lossy().into_owned()),
        ("AWGM_MODULE_DIR", h.fx.d.join("mod").to_string_lossy().into_owned()),
        ("AWGM_DATA_FILE", h.fx.d.join("data/firc.json").to_string_lossy().into_owned()),
        ("AWGM_RUN_DIR", h.fx.d.join("run").to_string_lossy().into_owned()),
        ("AWGM_CORE_VERSION", awgm_proto::VERSION.to_owned()),
    ]);
    let get = |k: &str| env.get(k).map(|v| v.to_string());
    assert_eq!(crate::uninstall::uninstall_at(&h.fx.root, get).await, awgm_proto::exit::OK);
    let raw: serde_json::Value = serde_json::from_slice(&fs::read(h.fx.d.join("data/firc.json")).unwrap()).unwrap();
    assert_eq!(raw["owner"], "user");
    assert!(!h.fx.has_mark());
    h.assert_control("0.10.0-1");
    assert_eq!(h.fx.root_read("opt/etc/firc/firc.conf"), conf);
    assert_eq!(h.fx.root_read("opt/etc/firc/groups.yaml"), groups);
    assert_eq!(h.fx.root_read("opt/etc/firc/tunnels.yaml"), tunnels);
    assert!(h.fx.opkg_calls().is_empty());
    assert!(h.fx.s99_calls().iter().any(|c| c == "args:restart"));
    assert!(h.fx.s99_calls().iter().any(|c| c == "args:start"));
    assert!(!h.fx.fircd_calls().iter().any(|c| c.contains("--purge")));
    assert!(h.fx.fircd_calls().iter().any(|c| c.contains("--release")));
    // Отдельный демон S99 запустился и будет убран Drop стенда.
    assert!(!h.fx.pids("standalone.pids").is_empty());
}

// B32/B33: обновление при владельце-пользователе отклоняется до команд.
#[tokio::test]
async fn b32_upgrade_refused_owner_user_without_commands() {
    let h = H::new("upg-user", Some("firc"), Some("0.10.0-1"), Owner::User).await;
    h.fx.published("0.11.0-1");
    let pm = h.pm.clone();
    let error = blocking(move || pm.start_upgrade()).await.unwrap_err();
    assert_eq!((error.status, error.code.as_str()), (409, "firc.owner_user"));
    h.assert_refused_clean("upgrade").await;
    h.assert_control("0.10.0-1");
    assert!(!h.fx.has_mark());
    assert_eq!(h.manager.owner(), Owner::User);
    assert!(!h.manager.running());
    assert!(h.lock.status().error.as_deref().unwrap().contains("FIRC не передан"));
}

// B31: opkg поставил не ту версию — ошибка проверки, процесс остановлен,
// метка и владелец AWGM сохранены.
#[tokio::test]
async fn b31_wrong_installed_version_is_error_and_stays_stopped() {
    let h = H::new("upg-wrong", Some("firc"), Some("0.10.0-1"), Owner::Awgm).await;
    h.publish_update("0.11.0-1");
    h.fx.write("opkg.install-version", "0.10.5-1");
    h.restore_running().await;
    let error = h.failed_upgrade().await;
    assert!(error.message.contains("ожидалась 0.11.0-1"), "{error:?}");
    assert!(error.message.contains("0.10.5-1"), "{error:?}");
    h.assert_control("0.10.5-1");
    h.assert_awgm_stopped();
    assert!(h.lock.status().error.as_deref().unwrap().contains("0.10.5-1"));
}

// B31/B27: opkg remove удалил пакет, но вышел с ошибкой — ошибка сохранена,
// владелец и метка приведены к пользователю, конфигурация осталась.
#[tokio::test]
async fn b31_uninstall_gone_with_error_cleans_owner() {
    let h = H::new("un-gone", None, Some("0.10.0-1"), Owner::Awgm).await;
    h.fx.mark("opkg.remove-gone-exit1");
    let conf = h.fx.root_read("opt/etc/firc/firc.conf");
    let pm = h.pm.clone();
    let error = blocking(move || pm.uninstall()).await.unwrap_err();
    assert!(error.message.contains("remove gone but failed"), "{error:?}");
    h.assert_pkg_absent();
    assert!(!h.fx.has_mark());
    assert_eq!(h.manager.owner(), Owner::User);
    assert_eq!(h.fx.root_read("opt/etc/firc/firc.conf"), conf);
    assert!(h.lock.status().error.as_deref().unwrap().contains("remove gone but failed"));
}

// B33/B42: отказ рабочего потока (канал закрыт) — 500 internal до принятия,
// без событий, команд и без изменения состояния/ошибки замка.
#[tokio::test]
async fn b42_closed_worker_channel_refuses_without_side_effects() {
    let h = H::new("worker-closed", None, None, Owner::User).await;
    let (jobs, rx) = std::sync::mpsc::channel();
    drop(rx);
    let broken = PackageManager {
        inner: Arc::clone(&h.pm.inner),
        jobs,
        accept: Arc::clone(&h.pm.accept),
    };
    let err = broken.start_install().unwrap_err();
    assert_eq!((err.status, err.code.as_str()), (500, "internal"));
    assert!(err.message.contains("поток пакетных операций остановлен"), "{err:?}");
    assert_eq!(h.lock.status(), OpStatus::default());
    h.assert_refused_clean("install").await;
    assert!(!h.fx.has_mark());
    assert_eq!(h.manager.owner(), Owner::User);
}

// B33/B42: занятый замок даёт 409 busy сразу, не дожидаясь мьютекса приёма,
// без событий, команд и изменения состояния текущей операции.
#[tokio::test]
async fn b42_busy_does_not_wait_for_accept_mutex() {
    let h = H::new("busy-fast", None, None, Owner::User).await;
    let _busy = h.lock.begin(Action::Enable).expect("замок свободен");
    let _accept = h.pm.accept.lock().unwrap();
    let err = h.pm.start_install().unwrap_err();
    assert_eq!(err.code, "firc.busy");
    assert_eq!(
        h.lock.status(),
        OpStatus { busy: true, action: Some(Action::Enable), error: None }
    );
    drop((_accept, _busy));
    h.sync_events().await;
    assert_eq!(h.events("install-started"), 0);
    assert!(h.fx.opkg_calls().is_empty());
    assert!(h.fx.fetch_calls().is_empty());
}
