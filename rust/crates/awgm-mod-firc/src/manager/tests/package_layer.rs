//! Точки входа пакетного слоя D3 к менеджеру жизненного цикла (B31, B40).

use std::time::Duration;

use super::super::*;
use super::fixture::*;

// B40: package_restore_owned сначала доводит незавершённую смену владельца и
// публикует инвалидацию после действий, даже если managed процесс не запускался.
#[tokio::test]
async fn b40_package_restore_owned_settles_pending_and_publishes() {
    let mut fx = Fx::new("package-restore-pending").await;
    fx.crash_after("adopt:flag", |m| m.adopt()).await;
    assert_eq!(fx.pending(), Some(Pending::Adopt));
    fx.restart_manager().await;
    assert!(!fx.block(|m| m.package_restore_owned()).await.unwrap());
    fx.assert_user_recovered("package-restore");
    assert!(fx.wait_for_publish("start").await);
}

// B31/B32/B33: шаги пакетного слоя ставят и снимают метку, меняют владельца,
// останавливают и восстанавливают принадлежащий процесс; события доставляются.
#[tokio::test]
async fn b31_package_layer_flag_owner_stop_restore() {
    let fx = Fx::new("package-steps").await;
    fx.block(|m| m.package_set_disabled()).await.unwrap();
    assert!(fx.flag());
    fx.block(|m| m.package_set_owner(Owner::Awgm)).await.unwrap();
    assert_eq!(fx.manager.owner(), Owner::Awgm);
    assert!(fx.wait_for_publish("owner").await);
    fx.set_holder(Some("firc"));
    assert!(fx.block(|m| m.package_restore_owned()).await.unwrap());
    assert!(fx.manager.snapshot().running());
    assert!(fx.wait_for_publish("start").await);
    assert!(fx.block(|m| m.package_stop_owned()).await.unwrap());
    assert!(!fx.manager.snapshot().running());
    awgm_devkit::assert_reaped(fx.last_pid());
    assert!(fx.wait_for_publish("stop").await);
    fx.block(|m| m.package_clear_disabled()).await.unwrap();
    assert!(!fx.flag());
}

// B40: после начала остановки модуля шаг пакетного слоя отказывает до
// побочных эффектов и не публикует инвалидацию.
#[tokio::test]
async fn b40_package_step_refuses_after_shutdown_started() {
    let fx = Fx::new("package-stopping").await;
    let active = fx.manager.enter().unwrap();
    let (shutdown, rx) = fx.start_shutdown_waiting();
    tokio::time::timeout(Duration::from_secs(2), rx)
        .await
        .expect("shutdown дошёл до ожидания активной операции")
        .unwrap();
    let error = fx.block(|m| m.package_set_disabled()).await.unwrap_err();
    assert_eq!((error.status, error.code.as_str()), (503, "unavailable"));
    assert!(!fx.flag());
    drop(active);
    shutdown.await.unwrap();
    assert!(fx.publish_reasons().is_empty(), "{:?}", fx.publish_reasons());
}
