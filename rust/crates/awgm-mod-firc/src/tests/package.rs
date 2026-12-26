//! B27/B31–B33/B42: HTTP-ручки пакетных операций FIRC через модуль.

use std::fs::File;
use std::io::{Read, Write};
use std::path::PathBuf;

use tokio::task::JoinHandle;

use awgm_proto::env as ev;

use super::package_support;
use super::*;

async fn package_module(name: &str, version: Option<&str>, owner: Option<&str>) -> H {
    let mut h = H::new(name).await;
    package_support::init_fixture(&h.rig.d, &h.root);
    let fetch = h.rig.d.join("awgm-fetch");
    h.rig.env.insert(ev::FETCH, fetch.to_string_lossy().into_owned());
    h.rig.fake.rule("GET", "/exclusive", 200, json!({"group": "routing"}));
    if let Some(version) = version {
        package_support::install_package_tree(&h.rig.d, &h.root, version);
    }
    if let Some(owner) = owner {
        write_owner(&h.rig.data(), owner);
        if owner == "awgm" {
            package_support::write_file(&h.root.join("opt/etc/firc/disabled"), "");
        }
    }
    h
}

fn wait_invalidation(h: &H, reason: &'static str) -> mpsc::UnboundedReceiver<()> {
    let (tx, rx) = mpsc::unbounded_channel();
    h.rig.fake.on("POST", "/events", move |r| {
        if r.body["resource"] == RESOURCE_STATUS && r.body["reason"] == reason {
            let _ = tx.send(());
        }
    });
    rx
}

fn event_reasons(h: &H) -> Vec<String> {
    h.rig
        .events()
        .into_iter()
        .filter_map(|e| e["reason"].as_str().map(str::to_owned))
        .collect()
}

fn release_gate(mut gate: File) {
    gate.write_all(b"x\n").unwrap();
    gate.flush().unwrap();
}

fn gate_reader(path: PathBuf) -> JoinHandle<u8> {
    tokio::task::spawn_blocking(move || {
        let mut byte = [0u8; 1];
        File::open(path).unwrap().read_exact(&mut byte).unwrap();
        byte[0]
    })
}

fn gate_pair(h: &H, name: &str) -> (PathBuf, File) {
    let (_, gate) = h.rig.d.pipe(name);
    let started = if name.starts_with("opkg") {
        "install.started"
    } else {
        "fetch.started"
    };
    (h.rig.d.fifo(started), gate)
}

struct GatedInstall {
    h: H,
    m: Running,
    gate: File,
    done: mpsc::UnboundedReceiver<()>,
}

async fn gated_install(name: &str, gate_name: &str) -> GatedInstall {
    let h = package_module(name, None, None).await;
    let (started_path, gate) = gate_pair(&h, gate_name);
    let m = h.started().await;
    let started = gate_reader(started_path);
    let done = wait_invalidation(&h, "install");
    let (st, v) = h.call_at("POST", "/api/m/firc/install", Some(VERSION), "").await;
    assert_eq!((st, v), (202, Value::Null));
    assert_eq!(started.await.unwrap(), b'x');
    GatedInstall { h, m, gate, done }
}

// B27/B31/B32/B42: установка, проверка версии, обновление, отказ удаления при
// праве FIRC и удаление с сохранением конфигурации через API модуля.
#[tokio::test]
async fn firc_b42_b31_b27_package_endpoints() {
    let h = package_module("d3-pkg", None, None).await;
    package_support::write_file(&h.root.join("opt/etc/firc/firc.conf"), "conf: user\n");
    let m = h.started().await;

    let (st, v) = h.status().await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["state"], "absent");
    assert_eq!(v["owner"], "user");
    assert!(v.get("latestVersion").is_none());

    let (st, v) = h.call_at("POST", "/api/m/firc/check", Some(VERSION), "").await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["latestVersion"], "0.10.0-1");
    assert!(v.get("updateAvailable").is_none());
    assert!(v.get("checkError").is_none());

    let mut installed = wait_invalidation(&h, "install");
    let (st, v) = h.call_at("POST", "/api/m/firc/install", Some(VERSION), "").await;
    assert_eq!((st, v), (202, Value::Null));
    installed.recv().await.unwrap();
    assert!(event_reasons(&h).iter().any(|r| r == "install-started"));
    let (st, v) = h.status().await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["state"], "ready");
    assert_eq!(v["version"], "0.10.0-1");
    assert_eq!(v["owner"], "awgm");
    assert_eq!(v["running"], false);
    assert_eq!(v["op"], json!({"busy": false}));
    assert!(h.root.join("opt/etc/firc/disabled").exists());
    assert_eq!(
        std::fs::read_to_string(h.root.join("opt/etc/firc/firc.conf")).unwrap(),
        "conf: user\n"
    );

    package_support::publish_feed(&h.rig.d, &h.root, "0.11.0-1");
    package_support::write_file(&h.rig.d.join("source.ipk"), package_support::ipk_bytes("0.11.0-1"));
    let (st, v) = h.call_at("POST", "/api/m/firc/check", Some(VERSION), "").await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["latestVersion"], "0.11.0-1");
    assert_eq!(v["updateAvailable"], true);
    assert!(v.get("checkError").is_none());

    // Ошибка чтения фидов — 200 и причина в checkError, состояние не меняется.
    package_support::write_file(&h.rig.d.join("opkg.info-fail"), "");
    let (st, v) = h.call_at("POST", "/api/m/firc/check", Some(VERSION), "").await;
    assert_eq!(st, 200, "{v}");
    assert!(v.get("latestVersion").is_none());
    assert!(v["checkError"].as_str().unwrap().contains("info failed"), "{v}");
    std::fs::remove_file(h.rig.d.join("opkg.info-fail")).unwrap();

    let mut upgraded = wait_invalidation(&h, "upgrade");
    let (st, v) = h.call_at("POST", "/api/m/firc/upgrade", Some(VERSION), "").await;
    assert_eq!((st, v), (202, Value::Null));
    upgraded.recv().await.unwrap();
    assert!(event_reasons(&h).iter().any(|r| r == "upgrade-started"));
    let (st, v) = h.status().await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["state"], "ready");
    assert_eq!(v["version"], "0.11.0-1");
    assert_eq!(v["owner"], "awgm");
    assert_eq!(
        std::fs::read_to_string(h.root.join("opt/etc/firc/firc.conf")).unwrap(),
        "conf: user\n"
    );

    // Право группы у FIRC — удаление пакета отклоняется до команд и событий.
    h.rig.fake.rule("GET", "/exclusive", 200, json!({"group": "routing", "holder": "firc"}));
    let refusals = event_reasons(&h);
    let (st, v) = h.call_at("POST", "/api/m/firc/uninstall", Some(VERSION), "").await;
    assert_eq!((st, v["code"].as_str()), (409, Some("firc.active")), "{v}");
    assert_eq!(event_reasons(&h), refusals);
    assert!(h.root.join("opt/lib/opkg/info/firc.control").exists());

    h.rig.fake.rule("GET", "/exclusive", 200, json!({"group": "routing"}));
    let mut uninstalled = wait_invalidation(&h, "uninstall");
    let (st, v) = h.call_at("POST", "/api/m/firc/uninstall", Some(VERSION), "").await;
    assert_eq!((st, v), (202, Value::Null));
    uninstalled.recv().await.unwrap();
    let (st, v) = h.status().await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["state"], "absent");
    assert_eq!(v["owner"], "user");
    assert!(!h.root.join("opt/lib/opkg/info/firc.control").exists());
    assert!(!h.root.join("opt/etc/firc/disabled").exists());
    assert_eq!(
        std::fs::read_to_string(h.root.join("opt/etc/firc/firc.conf")).unwrap(),
        "conf: user\n"
    );
    assert_eq!(m.stop().await, exit::OK);
}

// B42/B33: ответ 202 приходит после приёма операции исполняющим потоком, но до
// конца загрузки; статус показывает busy, второе действие — 409 busy, итог — в статусе.
#[tokio::test]
async fn firc_b42_http_202_before_download() {
    let h = package_module("d3-202", None, None).await;
    let (started_path, gate) = gate_pair(&h, "fetch.gate");
    let m = h.started().await;
    let mut finished = wait_invalidation(&h, "install");
    let started_reader = gate_reader(started_path);

    let call = h.call_at("POST", "/api/m/firc/install", Some(VERSION), "");
    tokio::pin!(call);
    tokio::pin!(started_reader);
    let response = tokio::select! {
        response = &mut call => response,
        byte = &mut started_reader => panic!("202 не пришёл до загрузки: fetch начался с {byte:?}"),
    };
    assert_eq!(response, (202, Value::Null));
    assert_eq!(started_reader.await.unwrap(), b'x');
    let during = event_reasons(&h);
    assert!(!during.iter().any(|r| r == "install-started" || r == "install"), "{during:?}");
    let (st, status) = h.status().await;
    assert_eq!(st, 200, "{status}");
    assert_eq!(status["op"], json!({"busy": true, "action": "install"}));
    assert_eq!(status["state"], "absent");
    let (st, v) = h.call_at("POST", "/api/m/firc/install", Some(VERSION), "").await;
    assert_eq!((st, v["code"].as_str()), (409, Some("firc.busy")), "{v}");

    release_gate(gate);
    finished.recv().await.unwrap();
    let (st, status) = h.status().await;
    assert_eq!(st, 200, "{status}");
    assert_eq!(status["state"], "ready");
    assert_eq!(status["owner"], "awgm");
    assert_eq!(status["op"], json!({"busy": false}));
    assert_eq!(m.stop().await, exit::OK);
    let ops = std::fs::read_to_string(h.rig.d.join("fircd.ops")).unwrap_or_default();
    assert!(ops.contains("release"), "остановка модуля подтверждает --release: {ops:?}");
}

// B31/B42: остановка модуля во время загрузки не даёт работнику после неё
// изменить пакет/метку/владельца; операция завершается ошибкой, система цела.
#[tokio::test]
async fn firc_b42_b31_stop_during_download() {
    let GatedInstall { h, m, gate, mut done } =
        gated_install("d3-stop-fetch", "fetch.gate").await;
    assert_eq!(m.stop().await, exit::OK);

    release_gate(gate);
    done.recv().await.unwrap();
    assert!(!h.root.join("opt/lib/opkg/info/firc.control").exists());
    assert!(!h.root.join("opt/etc/firc/disabled").exists());
    assert!(!h.rig.data().exists());
}

// B42/B31: ошибка после принятия (202) остаётся в op.error и публикует итог;
// секрет из вывода opkg в статус и журнал не попадает.
#[tokio::test]
async fn firc_b42_b31_http_failure_after_202() {
    let h = package_module("d3-fail", None, None).await;
    package_support::write_file(&h.rig.d.join("opkg.install-fail"), "boom https://h/x?secret=1");
    let m = h.started().await;
    let mut finished = wait_invalidation(&h, "install");
    let (st, v) = h.call_at("POST", "/api/m/firc/install", Some(VERSION), "").await;
    assert_eq!((st, v), (202, Value::Null));
    finished.recv().await.unwrap();
    let (st, status) = h.status().await;
    assert_eq!(st, 200, "{status}");
    assert_eq!(status["state"], "absent");
    assert_eq!(status["owner"], "awgm");
    let error = status["op"]["error"].as_str().unwrap();
    assert!(error.contains("boom [url]"), "{status}");
    assert!(!status.to_string().contains("secret"), "{status}");
    assert!(h.root.join("opt/etc/firc/disabled").exists());
    assert!(!event_reasons(&h).iter().any(|r| r == "secret"));
    assert_eq!(m.stop().await, exit::OK);
}

// B42/B32: отказ предусловия по HTTP — 409 до 202, без команд и событий;
// система и пакет не меняются, причина видна в op.error.
#[tokio::test]
async fn firc_b42_b32_http_refusal_sync() {
    let h = package_module("d3-refuse", Some("0.10.0-1"), Some("user")).await;
    let m = h.started().await;
    let before = event_reasons(&h);
    let (st, v) = h.call_at("POST", "/api/m/firc/upgrade", Some(VERSION), "").await;
    assert_eq!((st, v["code"].as_str()), (409, Some("firc.owner_user")), "{v}");
    assert_eq!(event_reasons(&h), before);
    assert!(!h.rig.d.join("opkg.calls").exists());
    assert!(!h.rig.d.join("fetch.calls").exists());
    let (st, status) = h.status().await;
    assert_eq!(st, 200, "{status}");
    assert_eq!(status["state"], "ready");
    assert_eq!(status["version"], "0.10.0-1");
    assert_eq!(status["owner"], "user");
    assert!(!h.root.join("opt/etc/firc/disabled").exists());
    assert!(status["op"]["error"].as_str().unwrap().contains("FIRC не передан"), "{status}");
    assert!(status.get("lastError").is_none(), "чистый отказ не меняет lastError: {status}");
    assert_eq!(m.stop().await, exit::OK);
}

// B33/B42: обрыв HTTP-клиента после запроса не отменяет уже начатое обновление:
// загрузка доходит до конца, метка и новый пакет на месте.
#[tokio::test]
async fn firc_b33_b42_http_disconnect() {
    let h = package_module("d3-disc", Some("0.10.0-1"), Some("awgm")).await;
    package_support::publish_feed(&h.rig.d, &h.root, "0.11.0-1");
    package_support::write_file(&h.rig.d.join("source.ipk"), package_support::ipk_bytes("0.11.0-1"));
    let (started_path, gate) = gate_pair(&h, "fetch.gate");
    let m = h.started().await;
    let started = gate_reader(started_path);
    let mut done = wait_invalidation(&h, "upgrade");

    let mut stream = tokio::net::UnixStream::connect(h.rig.sock()).await.unwrap();
    {
        use tokio::io::AsyncWriteExt;
        let req = format!(
            "POST /api/m/firc/upgrade HTTP/1.1\r\nHost: localhost\r\n{HEADER_CORE_VERSION}: {VERSION}\r\nContent-Length: 0\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).await.unwrap();
    }
    drop(stream);
    assert_eq!(started.await.unwrap(), b'x');
    let (st, status) = h.status().await;
    assert_eq!(st, 200, "{status}");
    assert_eq!(status["op"], json!({"busy": true, "action": "upgrade"}));
    let (st, v) = h.call_at("POST", "/api/m/firc/install", Some(VERSION), "").await;
    assert_eq!((st, v["code"].as_str()), (409, Some("firc.busy")), "{v}");

    release_gate(gate);
    done.recv().await.unwrap();
    let (st, status) = h.status().await;
    assert_eq!(st, 200, "{status}");
    assert_eq!(status["version"], "0.11.0-1");
    assert_eq!(status["owner"], "awgm");
    assert_eq!(status["op"], json!({"busy": false}));
    assert_eq!(m.stop().await, exit::OK);
}

// B31/B42: остановка модуля во время `opkg install` не ждёт его конца; opkg в
// своём сеансе доводит установку, метка и владелец записаны до.
#[tokio::test]
async fn firc_b42_b31_stop_during_opkg() {
    let GatedInstall { h, m, gate, mut done } =
        gated_install("d3-stop", "opkg.install-gate").await;
    assert!(!h.root.join("opt/lib/opkg/info/firc.control").exists());

    assert_eq!(m.stop().await, exit::OK);
    assert!(!h.root.join("opt/lib/opkg/info/firc.control").exists());
    let raw: Value = serde_json::from_slice(&std::fs::read(h.rig.data()).unwrap()).unwrap();
    assert_eq!(raw["owner"], "awgm");
    assert!(h.root.join("opt/etc/firc/disabled").exists());

    release_gate(gate);
    done.recv().await.unwrap();
    assert_eq!(
        std::fs::read_to_string(h.root.join("opt/lib/opkg/info/firc.control")).unwrap(),
        "Package: firc\nVersion: 0.10.0-1\n"
    );
}
