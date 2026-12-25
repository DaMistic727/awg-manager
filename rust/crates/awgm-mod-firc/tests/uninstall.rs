//! B39 через настоящий бинарь: хук удаления, `awgm-mod-firc uninstall`.

use std::process::{Command, Stdio};
use std::time::Duration;

use awgm_devkit::{TmpDir, exit_within};
use awgm_proto::VERSION;
use awgm_proto::env as ev;
use awgm_proto::testkit::FakeCore;

// B36/B39 через настоящий бинарь: хук удаления, `awgm-mod-firc uninstall`, при
// владельце-пользователе ничего не трогает и не слушает сокет.
#[tokio::test]
async fn firc_b39_uninstall_exits_zero_without_socket() {
    let d = TmpDir::new("fircuninst");
    let fake = FakeCore::start(&d.join("c.sock")).await;
    let (sock, data) = (d.join("m.sock"), d.join("firc.json"));
    let body = br#"{"schema":1,"owner":"user"}"#;
    std::fs::write(&data, body).unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_awgm-mod-firc"))
        .arg("uninstall")
        .env_clear()
        .env(ev::CORE_SOCK, d.join("c.sock"))
        .env(ev::MODULE_SOCK, &sock)
        .env(ev::MODULE_DIR, d.join("mod"))
        .env(ev::DATA_FILE, &data)
        .env(ev::RUN_DIR, d.join("run"))
        .env(ev::CORE_VERSION, VERSION)
        .stdin(Stdio::null())
        .spawn()
        .unwrap();
    // Граница — срок хука у ядра (HOOK_BOUND).
    let status = tokio::task::spawn_blocking(move || exit_within(child, Duration::from_secs(60))).await.unwrap();
    assert_eq!(status.code(), Some(0), "{status:?}");
    assert!(!sock.exists());
    assert_eq!(fake.requests(), []);
    assert_eq!(std::fs::read(&data).unwrap(), body);
}

// B13/B39: битый файл данных в хуке — 78, файл не тронут, сокет не слушается.
#[tokio::test]
async fn firc_b13_uninstall_corrupt_data_exits_78() {
    let d = TmpDir::new("fircuninstbad");
    let fake = FakeCore::start(&d.join("c.sock")).await;
    let (sock, data) = (d.join("m.sock"), d.join("firc.json"));
    std::fs::write(&data, "чужое").unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_awgm-mod-firc"))
        .arg("uninstall")
        .env_clear()
        .env(ev::CORE_SOCK, d.join("c.sock"))
        .env(ev::MODULE_SOCK, &sock)
        .env(ev::MODULE_DIR, d.join("mod"))
        .env(ev::DATA_FILE, &data)
        .env(ev::RUN_DIR, d.join("run"))
        .env(ev::CORE_VERSION, VERSION)
        .stdin(Stdio::null())
        .spawn()
        .unwrap();
    let status = tokio::task::spawn_blocking(move || exit_within(child, Duration::from_secs(60))).await.unwrap();
    assert_eq!(status.code(), Some(78), "{status:?}");
    assert!(!sock.exists());
    assert_eq!(fake.requests(), []);
    assert_eq!(std::fs::read(&data).unwrap(), "чужое".as_bytes());
}
