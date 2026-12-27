//! Интеграционные проверки доменного прокси FIRC через FakeCore и devkit.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use awgm_mod_firc::proxy::RESOURCE_DATA;
use awgm_mod_firc::{Owner, RESOURCE_STATUS};
use awgm_proto::events::CoreEvent;
use awgm_proto::{HEADER_CORE_VERSION, VERSION};
use axum::body::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Notify, mpsc};

use super::{H, Running, install_default_scripts, ready_root, write_control, write_owner};
use crate::exit;
use crate::testutil::exclusive_rules;

const FIRST_FRAME: &[u8] = b"event: sync\ndata: {\"n\":1}\n\n";
const SECOND_FRAME: &[u8] = b"event: sync\ndata: {\"n\":2}\n\n";
const SSE_URI: &str = "/api/m/firc/v1/groups/g1/sync/events";

#[derive(Debug, Clone)]
struct Seen {
    method: String,
    path: String,
    query: Option<String>,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

struct Reply {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Reply {
    fn json(status: u16, body: &str) -> Reply {
        Reply {
            status,
            headers: vec![("content-type".to_owned(), "application/json".to_owned())],
            body: body.as_bytes().to_vec(),
        }
    }

    fn with_header(mut self, name: &str, value: &str) -> Reply {
        self.headers.push((name.to_owned(), value.to_owned()));
        self
    }
}

async fn read_request(stream: &mut tokio::net::UnixStream) -> Option<Seen> {
    let mut buf = Vec::new();
    let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        let n = stream.read_buf(&mut buf).await.ok()?;
        if n == 0 {
            return None;
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let mut lines = head.split("\r\n");
    let mut first = lines.next()?.split_whitespace();
    let method = first.next()?.to_owned();
    let target = first.next()?.to_owned();
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_owned());
        }
    }
    let len = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    let mut body = buf[head_end..].to_vec();
    while body.len() < len {
        let n = stream.read_buf(&mut body).await.ok()?;
        if n == 0 {
            break;
        }
    }
    body.truncate(len);
    let (path, query) = match target.split_once('?') {
        Some((path, query)) => (path.to_owned(), Some(query.to_owned())),
        None => (target, None),
    };
    Some(Seen {
        method,
        path,
        query,
        headers,
        body,
    })
}

struct Fircd {
    hits: Arc<Mutex<Vec<Seen>>>,
    connections: Arc<AtomicUsize>,
}

impl Fircd {
    fn hits(&self) -> Vec<Seen> {
        self.hits.lock().unwrap().clone()
    }

    fn connected(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }
}

fn bind_fircd(root: &Path) -> (tokio::net::UnixListener, Arc<Mutex<Vec<Seen>>>, Arc<AtomicUsize>) {
    let sock = root.join("tmp/firc/firc.sock");
    std::fs::create_dir_all(sock.parent().unwrap()).unwrap();
    (
        tokio::net::UnixListener::bind(&sock).unwrap(),
        Arc::new(Mutex::new(Vec::new())),
        Arc::new(AtomicUsize::new(0)),
    )
}

async fn start_fircd(
    root: &Path,
    respond: impl Fn(&Seen) -> Option<Reply> + Send + Sync + 'static,
) -> Fircd {
    let (listener, hits, connections) = bind_fircd(root);
    let hits_task = Arc::clone(&hits);
    let connections_task = Arc::clone(&connections);
    let respond = Arc::new(respond);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            connections_task.fetch_add(1, Ordering::SeqCst);
            let hits = Arc::clone(&hits_task);
            let respond = Arc::clone(&respond);
            tokio::spawn(async move {
                let Some(seen) = read_request(&mut stream).await else {
                    return;
                };
                hits.lock().unwrap().push(seen.clone());
                let Some(reply) = respond(&seen) else {
                    return;
                };
                let mut head = format!(
                    "HTTP/1.1 {} OK\r\nContent-Length: {}\r\nConnection: close\r\n",
                    reply.status,
                    reply.body.len()
                );
                for (name, value) in reply.headers {
                    head.push_str(&format!("{name}: {value}\r\n"));
                }
                head.push_str("\r\n");
                let _ = stream.write_all(head.as_bytes()).await;
                let _ = stream.write_all(&reply.body).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    Fircd { hits, connections }
}

struct SseFircd {
    hits: Arc<Mutex<Vec<Seen>>>,
    connections: Arc<AtomicUsize>,
    next_frame: Arc<Notify>,
    closed_rx: mpsc::UnboundedReceiver<usize>,
}

impl SseFircd {
    fn start(root: &Path) -> SseFircd {
        let (listener, hits, connections) = bind_fircd(root);
        let next_frame = Arc::new(Notify::new());
        let (closed_tx, closed_rx) = mpsc::unbounded_channel();
        let hits_task = Arc::clone(&hits);
        let connections_task = Arc::clone(&connections);
        let next_task = Arc::clone(&next_frame);
        let tx_task = closed_tx;
        tokio::spawn(async move {
            let mut id = 0usize;
            while let Ok((mut stream, _)) = listener.accept().await {
                connections_task.fetch_add(1, Ordering::SeqCst);
                id += 1;
                let my_id = id;
                let hits = Arc::clone(&hits_task);
                let next = Arc::clone(&next_task);
                let closed = tx_task.clone();
                tokio::spawn(async move {
                    let Some(seen) = read_request(&mut stream).await else {
                        return;
                    };
                    hits.lock().unwrap().push(seen);
                    let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n";
                    if stream.write_all(head.as_bytes()).await.is_err()
                        || stream.write_all(FIRST_FRAME).await.is_err()
                    {
                        let _ = closed.send(my_id);
                        return;
                    }
                    let mut byte = [0u8; 1];
                    tokio::select! {
                        _ = next.notified() => {
                            let _ = stream.write_all(SECOND_FRAME).await;
                            let _ = stream.shutdown().await;
                        }
                        _ = stream.read(&mut byte) => {
                            let _ = closed.send(my_id);
                        }
                    }
                });
            }
        });
        SseFircd {
            hits,
            connections,
            next_frame,
            closed_rx,
        }
    }

    fn hits(&self) -> Vec<Seen> {
        self.hits.lock().unwrap().clone()
    }

    fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    fn release_second_frame(&self) {
        self.next_frame.notify_one();
    }

    async fn closed(&mut self) -> usize {
        self.closed_rx.recv().await.expect("поток закрыт")
    }
}

async fn open_client(sock: &Path) -> hyper::client::conn::http1::SendRequest<Full<Bytes>> {
    let stream = tokio::net::UnixStream::connect(sock).await.unwrap();
    let (tx, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream)).await.unwrap();
    tokio::spawn(conn);
    tx
}

async fn send_raw(
    h: &H,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> hyper::Response<Incoming> {
    let mut builder = hyper::Request::builder()
        .method(method)
        .uri(path)
        .header("host", "localhost")
        .header(HEADER_CORE_VERSION, VERSION);
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    let mut tx = open_client(&h.rig.sock()).await;
    tx.send_request(builder.body(Full::new(Bytes::from(body.to_owned()))).unwrap())
        .await
        .unwrap()
}

struct RawReply {
    status: u16,
    body: Vec<u8>,
}

async fn call_raw(
    h: &H,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> RawReply {
    let resp = send_raw(h, method, path, headers, body).await;
    let status = resp.status().as_u16();
    let body = resp.into_body().collect().await.unwrap().to_bytes().to_vec();
    RawReply { status, body }
}

async fn sse_event(body: &mut Incoming, rest: &mut Vec<u8>) -> Vec<u8> {
    loop {
        if let Some(i) = rest.windows(2).position(|w| w == b"\n\n") {
            return rest.drain(..i + 2).collect();
        }
        let frame = body
            .frame()
            .await
            .expect("поток оборван до кадра")
            .expect("кадр тела")
            .into_data()
            .expect("кадр данных");
        rest.extend_from_slice(&frame);
    }
}

fn data_events(h: &H) -> Vec<Value> {
    h.rig
        .events()
        .into_iter()
        .filter(|event| event["resource"] == RESOURCE_DATA)
        .collect()
}

async fn settle() {
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
}

async fn open_sse(h: &H) -> (Incoming, Vec<u8>) {
    let resp = send_raw(h, "GET", SSE_URI, &[], "").await;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers().get("content-type").unwrap(), "text/event-stream");
    let mut body = resp.into_body();
    let mut rest = Vec::new();
    assert_eq!(sse_event(&mut body, &mut rest).await, FIRST_FRAME);
    (body, rest)
}


async fn awgm_h(name: &str) -> H {
    let h = H::new(name).await;
    ready_root(&h.root);
    write_owner(&h.rig.data(), "awgm");
    h.rig.fake.rule("GET", "/exclusive", 200, json!({"group": "routing"}));
    h.script("opt/bin/fircd", "exit 0");
    h
}

async fn awgm_module(name: &str) -> (H, Running) {
    let h = awgm_h(name).await;
    let m = h.started().await;
    (h, m)
}

#[tokio::test]
async fn b15_b16_v1_forwards_0100_routes_and_rejects_bad_paths() {
    let h = H::new("v1-routes").await;
    ready_root(&h.root);
    let fircd = start_fircd(&h.root, |seen| {
        Some(Reply::json(200, &format!("{{\"path\":\"{}\"}}", seen.path)))
    })
    .await;
    let m = h.started().await;

    for (path, upstream) in [
        ("/api/m/firc/v1/tunnels/state", "/api/v1/tunnels/state"),
        ("/api/m/firc/v1/groups/g1/icon", "/api/v1/groups/g1/icon"),
        ("/api/m/firc/v1/system/autolist/candidates/example.com/add", "/api/v1/system/autolist/candidates/example.com/add"),
        ("/api/m/firc/v1/strategies/parse?x=1&y=%2f", "/api/v1/strategies/parse"),
    ] {
        let (status, value) = h.call_at("GET", path, Some(VERSION), "").await;
        assert_eq!(status, 200, "{path}: {value}");
        assert_eq!(value["path"], upstream, "{path}");
    }
    let hits = fircd.hits();
    assert_eq!(hits.len(), 4);
    assert_eq!(hits[3].query.as_deref(), Some("x=1&y=%2f"));
    let connected = fircd.connected();

    for (method, path, want_status, want_code) in [
        ("POST", "/api/m/firc/v1/auth/login", 403, "firc.route_forbidden"),
        ("POST", "/api/m/firc/v1/system/restart", 403, "firc.route_forbidden"),
        ("GET", "/api/m/firc/v1/system/update/check", 403, "firc.route_forbidden"),
        ("POST", "/api/m/firc/v1/system/hooks/iflayer", 403, "firc.route_forbidden"),
        ("GET", "/api/m/firc/v1/groups/../status", 400, "firc.invalid_path"),
        ("GET", "/api/m/firc/v1/groups/%2e%2e/x", 400, "firc.invalid_path"),
        ("GET", "/api/m/firc/v1/groups%2f..%2fx", 400, "firc.invalid_path"),
        ("GET", "/api/m/firc/v1/a%5cb", 400, "firc.invalid_path"),
        ("GET", "/api/m/firc/v1/a%00b", 400, "firc.invalid_path"),
        ("GET", "/api/m/firc/v1/groups//x", 400, "firc.invalid_path"),
        ("GET", "/api/m/firc/v1/groups/./x", 400, "firc.invalid_path"),
        ("GET", "/api/m/firc/v1/groups/", 400, "firc.invalid_path"),
        ("GET", "/api/m/firc/v1/a%zz", 400, "firc.invalid_path"),
        ("GET", "/api/m/firc/v1x", 400, "firc.invalid_path"),
        ("GET", "/api/m/firc/v1", 400, "firc.invalid_path"),
        ("GET", "/api/m/firc/v1/metrics", 404, "firc.route_not_found"),
        ("POST", "/api/m/firc/v1/groupsfoo", 404, "firc.route_not_found"),
        ("PUT", "/api/m/firc/v1/system/settings/extra", 404, "firc.route_not_found"),
    ] {
        let (status, value) = h.call_at(method, path, Some(VERSION), "SECRET-BODY").await;
        assert_eq!(
            (status, value["code"].as_str()),
            (want_status, Some(want_code)),
            "{method} {path}: {value}"
        );
        assert!(!value.to_string().contains("SECRET-BODY"), "{value}");
    }
    let upgrade = call_raw(
        &h,
        "GET",
        "/api/m/firc/v1/groups",
        &[("upgrade", "websocket"), ("connection", "upgrade")],
        "",
    )
    .await;
    assert_eq!(upgrade.status, 400);
    assert_eq!(serde_json::from_slice::<Value>(&upgrade.body).unwrap()["code"], "firc.upgrade_unsupported");
    assert_eq!(fircd.connected(), connected);
    assert_eq!(fircd.hits().len(), 4);
    assert!(data_events(&h).is_empty());
    assert_eq!(m.stop().await, exit::OK);
}

#[tokio::test]
async fn b4_v1_refuses_before_socket_until_package_is_ready() {
    let h = H::new("v1-not-ready").await;
    let fircd = start_fircd(&h.root, |_| Some(Reply::json(200, "{}"))).await;
    let m = h.started().await;

    for state in ["absent", "old", "binary"] {
        if state == "old" {
            write_control(&h.root, "0.9.2-1");
        } else if state == "binary" {
            std::fs::remove_dir_all(h.root.join("opt/lib/opkg/info")).unwrap();
            std::fs::create_dir_all(h.root.join("opt/sbin")).unwrap();
            std::fs::write(h.root.join("opt/sbin/fircd"), b"x").unwrap();
        }
        let (status, value) = h.call_at("GET", "/api/m/firc/v1/groups", Some(VERSION), "").await;
        assert_eq!(
            (status, value["code"].as_str()),
            (409, Some("firc.not_ready")),
            "{state}: {value}"
        );
    }
    assert_eq!(fircd.connected(), 0);
    assert!(data_events(&h).is_empty());
    assert_eq!(m.stop().await, exit::OK);

    let h = H::new("v1-state-err").await;
    let root = h.root.clone();
    std::fs::create_dir_all(root.join("opt/lib/opkg")).unwrap();
    std::fs::write(root.join("opt/lib/opkg/info"), b"not a directory").unwrap();
    let fircd = start_fircd(&root, |_| Some(Reply::json(200, "{}"))).await;
    let m = h.started().await;
    let (status, value) = h.call_at("GET", "/api/m/firc/v1/groups", Some(VERSION), "").await;
    assert_eq!((status, value["code"].as_str()), (500, Some("internal")), "{value}");
    assert_eq!(fircd.connected(), 0);
    assert_eq!(m.stop().await, exit::OK);
}

#[tokio::test]
async fn b32_b15_v1_owner_gate_changes_and_domain_errors_pass_through() {
    let h = H::new("v1-owner").await;
    ready_root(&h.root);
    let (_args, _s99, _proc) = install_default_scripts(&h);
    exclusive_rules(&h.rig.fake, Arc::new(std::sync::Mutex::new(None)), None);
    let fircd = start_fircd(&h.root, |seen| {
        if seen.method == "POST" && seen.path == "/api/v1/groups/g1" {
            Some(
                Reply::json(422, "{\"error\":\"daemon says no\"}")
                    .with_header("x-daemon", "yes")
                    .with_header("set-cookie", "fircsid=1; Path=/"),
            )
        } else {
            Some(Reply::json(200, "{\"ok\":true}"))
        }
    })
    .await;
    let m = h.started().await;

    let (status, value) = h.call_at("GET", "/api/m/firc/v1/groups", Some(VERSION), "").await;
    assert_eq!((status, value["ok"].as_bool()), (200, Some(true)));
    let (status, value) = h.call_at("POST", "/api/m/firc/v1/groups/g1", Some(VERSION), "{\"name\":\"x\"}").await;
    assert_eq!((status, value["code"].as_str()), (409, Some("firc.owner_user")), "{value}");
    for method in ["PUT", "PATCH", "DELETE", "OPTIONS"] {
        let (status, value) = h.call_at(method, "/api/m/firc/v1/groups/g1", Some(VERSION), "").await;
        assert_eq!((status, value["code"].as_str()), (409, Some("firc.owner_user")), "{method}: {value}");
    }
    let head = call_raw(&h, "HEAD", "/api/m/firc/v1/groups/g1", &[], "").await;
    assert_eq!((head.status, head.body.is_empty()), (409, true));
    assert_eq!(fircd.hits().len(), 1);
    assert!(data_events(&h).is_empty());

    let (status, value) = h.call_at("POST", "/api/m/firc/adopt", Some(VERSION), "").await;
    assert_eq!((status, value), (204, Value::Null));
    let (_, status) = h.status().await;
    assert_eq!(status["owner"], json!(Owner::Awgm));

    let resp = send_raw(
        &h,
        "POST",
        "/api/m/firc/v1/groups/g1?save=true",
        &[
            ("cookie", "session=panel-secret"),
            ("authorization", "Bearer panel-secret"),
            ("x-test", "kept"),
        ],
        "{\"name\":\"work\"}",
    )
    .await;
    let status = resp.status().as_u16();
    let headers = resp.headers().clone();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(status, 422);
    assert_eq!(headers.get("x-daemon").unwrap(), "yes");
    assert!(headers.get("set-cookie").is_none());
    assert_eq!(&body[..], br#"{"error":"daemon says no"}"#);
    let hits = fircd.hits();
    assert_eq!(hits.len(), 2);
    let hit = &hits[1];
    assert_eq!((hit.method.as_str(), hit.path.as_str(), hit.query.as_deref()), ("POST", "/api/v1/groups/g1", Some("save=true")));
    assert_eq!(hit.headers.get("x-test").map(String::as_str), Some("kept"));
    assert_eq!(hit.headers.get("host").map(String::as_str), Some("unix"));
    for gone in ["cookie", "authorization", "awgm-core-version", "awgm-module"] {
        assert!(!hit.headers.contains_key(gone), "{gone}: {:?}", hit.headers);
    }
    assert_eq!(&hit.body[..], br#"{"name":"work"}"#);
    assert_eq!(data_events(&h), [json!({"resource": "firc.data", "reason": "v1"})]);

    let (status, value) = h.call_at("POST", "/api/m/firc/return", Some(VERSION), "").await;
    assert_eq!((status, value), (204, Value::Null));
    let (status, value) = h.call_at("POST", "/api/m/firc/v1/groups/g1", Some(VERSION), "{}").await;
    assert_eq!((status, value["code"].as_str()), (409, Some("firc.owner_user")));
    assert_eq!(fircd.hits().len(), 2);
    let (status, value) = h.call_at("GET", "/api/m/firc/v1/groups", Some(VERSION), "").await;
    assert_eq!((status, value["ok"].as_bool()), (200, Some(true)));
    assert_eq!(data_events(&h).len(), 1);
    assert_eq!(m.stop().await, exit::OK);
}

#[tokio::test]
async fn b18_b19_v1_invalidation_matrix_and_connection_loss() {
    let (h, m) = awgm_module("v1-invalidation").await;
    let fircd = start_fircd(&h.root, |seen| {
        if seen.method == "PUT" && seen.path == "/api/v1/groups/g1" {
            Some(Reply::json(422, "{\"error\":\"refused\"}"))
        } else if seen.method == "POST" && seen.path == "/api/v1/groups/g2" {
            None
        } else {
            Some(Reply::json(200, "{}"))
        }
    })
    .await;
    let cases = [
        ("GET", "/api/m/firc/v1/groups", false, 200),
        ("HEAD", "/api/m/firc/v1/tunnels", false, 200),
        ("OPTIONS", "/api/m/firc/v1/system/settings", false, 200),
        ("POST", "/api/m/firc/v1/tunnels/preview", false, 200),
        ("POST", "/api/m/firc/v1/tunnels/probe", false, 200),
        ("POST", "/api/m/firc/v1/strategies/parse", false, 200),
        ("DELETE", "/api/m/firc/v1/strategies/parse", true, 200),
        ("POST", "/api/m/firc/v1/strategy-check", false, 200),
        ("DELETE", "/api/m/firc/v1/strategy-check?id=1", false, 200),
        ("POST", "/api/m/firc/v1/strategies", true, 200),
        ("PUT", "/api/m/firc/v1/strategy-files/quic.bin", true, 200),
        ("POST", "/api/m/firc/v1/system/autolist/probe", true, 200),
        ("POST", "/api/m/firc/v1/system/autolist/check", true, 200),
        ("POST", "/api/m/firc/v1/system/config/save", true, 200),
        ("PUT", "/api/m/firc/v1/groups/g1", true, 422),
        ("POST", "/api/m/firc/v1/groups/g2", true, 502),
        ("POST", "/api/m/firc/v1/groups/g1/unknown", true, 200),
    ];
    let mut expected = 0usize;
    for (method, path, mutating, want_status) in cases {
        let (status, _) = h.call_at(method, path, Some(VERSION), "{}").await;
        assert_eq!(status, want_status, "{method} {path}");
        if mutating {
            expected += 1;
        }
        assert_eq!(data_events(&h).len(), expected, "{method} {path}");
    }
    assert_eq!(fircd.hits().len(), cases.len());
    assert!(data_events(&h)
        .iter()
        .all(|e| e == &json!({"resource": "firc.data", "reason": "v1"})));
    assert_eq!(m.stop().await, exit::OK);
}

#[tokio::test]
async fn b33_v1_busy_during_lifecycle_operation_refuses_before_socket() {
    let h = awgm_h("v1-busy").await;
    let fircd = start_fircd(&h.root, |_| Some(Reply::json(200, "{}"))).await;
    let armed = h.rig.d.fifo("armed");
    let (release, mut release_writer) = h.rig.d.pipe("release");
    let m = h.started().await;
    h.rig.fake.rule("GET", "/exclusive", 200, json!({"group": "routing", "holder": "firc"}));
    h.rig.fake.rule("DELETE", "/exclusive", 204, json!(null));
    h.script(
        "opt/bin/fircd",
        &format!(
            "printf x > '{}'\nread _ < '{}'\nexit 0",
            armed.display(),
            release.display()
        ),
    );

    let sock = h.rig.sock();
    let disable = tokio::spawn(async move {
        let mut tx = open_client(&sock).await;
        let req = hyper::Request::builder()
            .method("POST")
            .uri("/api/m/firc/disable")
            .header("host", "localhost")
            .header(HEADER_CORE_VERSION, VERSION)
            .body(Full::new(Bytes::new()))
            .unwrap();
        let resp = tx.send_request(req).await.unwrap();
        let status = resp.status().as_u16();
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        (status, body)
    });
    tokio::task::spawn_blocking(move || {
        use std::io::Read;
        let mut byte = [0u8; 1];
        std::fs::File::open(&armed).unwrap().read_exact(&mut byte).unwrap();
    })
    .await
    .unwrap();

    for method in ["GET", "POST", "DELETE"] {
        let (status, value) = h.call_at(method, "/api/m/firc/v1/groups", Some(VERSION), "{}").await;
        assert_eq!((status, value["code"].as_str()), (409, Some("firc.busy")), "{method}: {value}");
    }
    assert_eq!(fircd.connected(), 0);
    assert!(data_events(&h).is_empty());

    use std::io::Write;
    release_writer.write_all(b"x\n").unwrap();
    release_writer.flush().unwrap();
    let (status, body) = disable.await.unwrap();
    assert_eq!((status, &body[..]), (204, &b""[..]));
    drop(release_writer);
    h.script("opt/bin/fircd", "exit 0");

    let (status, value) = h.call_at("POST", "/api/m/firc/v1/groups", Some(VERSION), "{}").await;
    assert_eq!(status, 200, "{value}");
    assert_eq!(fircd.hits().len(), 1);
    assert_eq!(data_events(&h).len(), 1);
    assert!(h.wait_for_publish("disable").await);
    let status_events: Vec<Value> = h
        .rig
        .events()
        .into_iter()
        .filter(|event| event["resource"] == RESOURCE_STATUS)
        .collect();
    assert!(
        status_events.iter().any(|event| event["reason"] == "disable"),
        "{status_events:?}"
    );
    assert_eq!(m.stop().await, exit::OK);
}

#[tokio::test]
async fn b17_v1_secrets_do_not_reach_logs_or_events() {
    let (h, m) = awgm_module("v1-secrets").await;
    let fircd = start_fircd(&h.root, |_| {
        Some(
            Reply::json(200, "{\"token\":\"RESPONSE-SECRET\"}")
                .with_header("x-daemon-secret", "HEADER-RESPONSE-SECRET"),
        )
    })
    .await;
    awgm_proto::log::take_lines();
    let reply = call_raw(
        &h,
        "PUT",
        "/api/m/firc/v1/groups/g1",
        &[
            ("cookie", "COOKIE-SECRET"),
            ("authorization", "Bearer AUTH-SECRET"),
            ("x-api-key", "HEADER-SECRET"),
        ],
        "BODY-SECRET",
    )
    .await;
    assert_eq!(reply.status, 200);
    assert_eq!(&reply.body[..], br#"{"token":"RESPONSE-SECRET"}"#);
    assert_eq!(fircd.hits().len(), 1);
    let events = data_events(&h);
    assert_eq!(events, [json!({"resource": "firc.data", "reason": "v1"})]);
    let logged = awgm_proto::log::take_lines().join("\n");
    assert!(!logged.contains("firc.data"), "{logged}");
    for secret in [
        "COOKIE-SECRET",
        "AUTH-SECRET",
        "HEADER-SECRET",
        "BODY-SECRET",
        "RESPONSE-SECRET",
        "HEADER-RESPONSE-SECRET",
    ] {
        assert!(!logged.contains(secret), "{secret}: {logged}");
        assert!(!events.iter().any(|e| e.to_string().contains(secret)), "{secret}");
    }
    assert_eq!(m.stop().await, exit::OK);
}

#[tokio::test]
async fn b20_v1_sse_viewers_client_and_module_stop() {
    let h = H::new("v1-sse").await;
    ready_root(&h.root);
    let mut fircd = SseFircd::start(&h.root);
    let m = h.started().await;

    let (status, value) = h.call_at("GET", SSE_URI, Some(VERSION), "").await;
    assert_eq!((status, value["code"].as_str()), (503, Some("firc.viewer_required")));
    assert_eq!(fircd.connections(), 0);

    h.rig.fake.emit(CoreEvent::Viewers { present: true });
    settle().await;
    let (mut body, mut rest) = open_sse(&h).await;
    fircd.release_second_frame();
    assert_eq!(sse_event(&mut body, &mut rest).await, SECOND_FRAME);
    assert!(body.collect().await.unwrap().to_bytes().is_empty());
    let hits = fircd.hits();
    assert_eq!(hits.len(), 1);
    assert_eq!((hits[0].method.as_str(), hits[0].path.as_str()), ("GET", "/api/v1/groups/g1/sync/events"));
    assert_eq!(hits[0].headers.get("host").map(String::as_str), Some("unix"));

    let (body, _rest) = open_sse(&h).await;
    h.rig.fake.emit(CoreEvent::Viewers { present: false });
    assert_eq!(fircd.closed().await, 2);
    assert!(body.collect().await.unwrap().to_bytes().is_empty());
    settle().await;
    let (status, value) = h.call_at("GET", SSE_URI, Some(VERSION), "").await;
    assert_eq!((status, value["code"].as_str()), (503, Some("firc.viewer_required")));
    assert_eq!(fircd.connections(), 2);

    h.rig.fake.emit(CoreEvent::Viewers { present: true });
    settle().await;
    let (body, _rest) = open_sse(&h).await;
    drop(body);
    assert_eq!(fircd.closed().await, 3);

    let (body, _rest) = open_sse(&h).await;
    assert_eq!(m.stop().await, exit::OK);
    assert_eq!(fircd.closed().await, 4);
    assert!(body.collect().await.unwrap().to_bytes().is_empty());
    assert_eq!(h.count("GET", "/events"), 1);
    assert_eq!(h.count("POST", "/events"), 0);
}

async fn start_pending(name: &str, data: &str) -> (H, Running, PathBuf, Fircd) {
    let h = H::new(name).await;
    ready_root(&h.root);
    let (_args, s99, _proc) = install_default_scripts(&h);
    exclusive_rules(&h.rig.fake, Arc::new(std::sync::Mutex::new(None)), None);
    std::fs::write(h.rig.data(), data).unwrap();
    let fircd = start_fircd(&h.root, |_| Some(Reply::json(200, "{}"))).await;
    let m = h.started().await;
    (h, m, s99, fircd)
}

async fn post_refused_for_owner_user(h: &H, fircd: &Fircd) {
    let (status, value) = h.call_at("POST", "/api/m/firc/v1/groups", Some(VERSION), "{}").await;
    assert_eq!(
        (status, value["code"].as_str()),
        (409, Some("firc.owner_user")),
        "{value}"
    );
    assert_eq!(fircd.connected(), 0);
}

#[tokio::test]
async fn b40_pending_return_is_settled_before_v1_gate() {
    let (h, m, s99, fircd) =
        start_pending("v1-pending-return", r#"{"schema":1,"owner":"awgm","pending":"return"}"#).await;
    let raw: Value = serde_json::from_slice(&std::fs::read(h.rig.data()).unwrap()).unwrap();
    assert_eq!(raw, json!({"schema": 1, "owner": "user"}));
    assert!(std::fs::read_to_string(&s99).unwrap().lines().any(|line| line == "restart"));
    post_refused_for_owner_user(&h, &fircd).await;
    assert_eq!(m.stop().await, exit::OK);
}

#[tokio::test]
async fn b40_pending_adopt_restores_disabled_flag_before_v1_gate() {
    let (h, m, s99, fircd) = start_pending(
        "v1-pending-adopt",
        r#"{"schema":1,"owner":"user","pending":"adopt","pending_disabled":true}"#,
    )
    .await;
    let raw: Value = serde_json::from_slice(&std::fs::read(h.rig.data()).unwrap()).unwrap();
    assert_eq!(raw, json!({"schema": 1, "owner": "user"}));
    assert!(h.root.join("opt/etc/firc/disabled").exists());
    assert!(!s99.exists());
    post_refused_for_owner_user(&h, &fircd).await;
    assert_eq!(m.stop().await, exit::OK);
}
