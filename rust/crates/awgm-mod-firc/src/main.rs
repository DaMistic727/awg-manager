//! Модуль FIRC (BEHAVIOR.md): старт по MODULES.md §4, владение процессом
//! `fircd`, операции жизненного цикла, статус интеграции, события ядра и
//! штатная остановка.

mod api;
mod log;

use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;

use awgm_mod_firc::{Data, FIRC_SCHEMA, Manager, OpLock};
use awgm_proto::core::Core;
use awgm_proto::env::Env;
use awgm_proto::exit;
use awgm_proto::start::{self, bind, fail, serve};
use tokio::sync::mpsc;

const NAME: &str = "firc";
/// Корень системы на роутере; тесты подставляют временный каталог.
const PACKAGE_ROOT: &str = "/";
/// Иной ненулевой код после `ready`: ядро делает один немедленный перезапуск (B11).
const CRASH: u8 = 1;

fn main() {
    if std::env::args().nth(1).as_deref() == Some("uninstall") {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("рантайм tokio");
        let code = rt.block_on(awgm_mod_firc::uninstall(|k| std::env::var(k).ok()));
        std::process::exit(code.into());
    }
    start::main(|stop| run(|k| std::env::var(k).ok(), stop));
}

/// Модуль от чтения окружения до выхода; результат — код выхода (MODULES.md §4).
/// Сокет слушается с самого начала: до `ready` ядро к модулю запросов не проксирует (§4).
pub async fn run(get: impl Fn(&str) -> Option<String>, stop: impl Future<Output = ()>) -> u8 {
    run_at(PathBuf::from(PACKAGE_ROOT), get, stop).await
}

async fn run_at(root: PathBuf, get: impl Fn(&str) -> Option<String>, stop: impl Future<Output = ()>) -> u8 {
    let env = match Env::read(get) {
        Ok(env) => env,
        Err(e) => return fail(exit::CONFIG, e),
    };
    let store = match awgm_store::load::<Data>(env.data_file.clone(), FIRC_SCHEMA, |w| log::warn(w)) {
        Ok(s) => s,
        Err(e) => return fail(exit::CONFIG, e),
    };
    let listener = match bind(&env.module_sock) {
        Ok(l) => l,
        Err(e) => return fail(exit::CONFIG, e),
    };
    let core = Core::from_env(&env, NAME.parse().expect("имя модуля годно"));
    let lock = Arc::new(OpLock::default());
    let (manager, crash) = match Manager::new(
        root.clone(),
        env.run_dir.clone(),
        store,
        core.clone(),
        Arc::clone(&lock),
        tokio::runtime::Handle::current(),
    ) {
        Ok(value) => value,
        Err(e) => return fail(exit::CONFIG, e),
    };
    let app = api::router(api::St {
        root,
        manager: manager.clone(),
        lock,
    });
    let server = serve(listener, app);
    let code = lifecycle(&core, &manager, crash, stop).await;
    // B7/B6: новых соединений нет, запросы в полёте дорабатывают; отмена
    // операций даёт им завершиться, а shutdown останавливает принадлежащий
    // fircd. Файл сокета оставляет ядро.
    log::info("модуль FIRC останавливается");
    let closing = server.close();
    let mgr = manager.clone();
    let stopping = tokio::task::spawn_blocking(move || mgr.shutdown());
    let _ = tokio::join!(closing, stopping);
    code
}

async fn lifecycle(
    core: &Core,
    manager: &Manager,
    mut crash: mpsc::UnboundedReceiver<awgm_mod_firc::ExitInfo>,
    stop: impl Future<Output = ()>,
) -> u8 {
    tokio::pin!(stop);
    let mut events = match start::connected(core).await {
        Ok(events) => events,
        Err(code) => return code,
    };
    let mgr = manager.clone();
    let mut converge = tokio::task::spawn_blocking(move || mgr.converge_on_start());
    let converged = tokio::select! {
        () = &mut stop => return exit::OK,
        result = &mut converge => result,
    };
    match converged {
        Ok(Ok(())) => {}
        Ok(Err(error)) => log::error(format_args!("приведение FIRC: {error}")),
        Err(error) => log::error(format_args!("приведение FIRC: {error}")),
    }
    if let Err(code) = start::ready(core).await {
        return code;
    }
    manager.mark_ready();
    loop {
        tokio::select! {
            biased;
            () = &mut stop => return exit::OK,
            Some(info) = crash.recv() => {
                log::error(format_args!("fircd упал ({info})"));
                return CRASH;
            }
            event = start::next(&mut events) => {
                if let Err(code) = event {
                    return code;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use awgm_devkit::TmpDir;
    use awgm_mod_firc::{FIRC_SCHEMA, MINIMUM_VERSION, RESOURCE_STATUS};
    use awgm_proto::events::{CoreEvent, HookName};
    use awgm_proto::manifest::{Capability, Manifest, stamp};
    use awgm_proto::testkit::{FakeCore, Recorded};
    use awgm_proto::{HEADER_CORE_VERSION, VERSION, env as ev};
    use http_body_util::{BodyExt, Full};
    use hyper::body::Bytes;
    use hyper_util::rt::TokioIo;
    use serde_json::{Value, json};
    use std::collections::HashMap;
    use std::sync::Arc;
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    use std::path::{Path, PathBuf};
    use tokio::sync::{mpsc, oneshot};
    use tokio::task::JoinHandle;

    /// Фейк ядра на сокете в `TmpDir`, окружение §0 и запуск `run_at` в задаче теста.
    struct H {
        d: TmpDir,
        fake: FakeCore,
        env: HashMap<&'static str, String>,
        root: PathBuf,
    }

    struct Running {
        task: JoinHandle<u8>,
        stop: oneshot::Sender<()>,
    }

    impl Running {
        async fn stop(self) -> u8 {
            self.stop.send(()).unwrap();
            self.task.await.unwrap()
        }
    }

    impl H {
        async fn new(name: &str) -> H {
            let d = TmpDir::new(name);
            std::fs::create_dir_all(d.join("data")).unwrap();
            std::fs::create_dir_all(d.join("run")).unwrap();
            let fake = FakeCore::start(&d.join("c.sock")).await;
            let p = |s: &str| d.join(s).to_string_lossy().into_owned();
            let env = HashMap::from([
                (ev::CORE_SOCK, p("c.sock")),
                (ev::MODULE_SOCK, p("m.sock")),
                (ev::MODULE_DIR, p("mod")),
                (ev::DATA_FILE, p("data/firc.json")),
                (ev::RUN_DIR, p("run")),
                (ev::CORE_VERSION, VERSION.to_owned()),
            ]);
            H { root: d.join("root"), d, fake, env }
        }

        fn data(&self) -> PathBuf {
            self.d.join("data/firc.json")
        }

        fn sock(&self) -> PathBuf {
            self.d.join("m.sock")
        }

        fn package_root(&self) -> PathBuf {
            self.root.clone()
        }

        fn spawn(&self) -> Running {
            let env = self.env.clone();
            let root = self.package_root();
            let (stop, rx) = oneshot::channel::<()>();
            let task = tokio::spawn(run_at(root, move |k| env.get(k).cloned(), async move {
                let _ = rx.await;
            }));
            Running { task, stop }
        }

        /// `run_at` до приёма фейком `POST /ready`; модуль вышел раньше — провал с его кодом.
        async fn started(&self) -> Running {
            let mut ready = self.hits("POST", "/ready");
            let mut m = self.spawn();
            tokio::select! {
                _ = ready.recv() => {}
                c = &mut m.task => panic!("модуль вышел до ready: {c:?}"),
            }
            m
        }

        fn hits(&self, method: &str, path: &str) -> mpsc::UnboundedReceiver<Recorded> {
            let (tx, rx) = mpsc::unbounded_channel();
            self.fake.on(method, path, move |r| {
                let _ = tx.send(r.clone());
            });
            rx
        }

        fn count(&self, method: &str, path: &str) -> usize {
            self.fake.requests().iter().filter(|r| r.method == method && r.path == path).count()
        }

        /// Запрос к сокету модуля, как его шлёт прокси ядра.
        async fn call_at(&self, method: &str, path: &str, version: Option<&str>, body: &str) -> (u16, Value) {
            let s = tokio::net::UnixStream::connect(self.sock()).await.unwrap();
            let (mut tx, conn) = hyper::client::conn::http1::handshake(TokioIo::new(s)).await.unwrap();
            tokio::spawn(conn);
            let mut req = hyper::Request::builder().method(method).uri(path).header("host", "localhost");
            if let Some(v) = version {
                req = req.header(HEADER_CORE_VERSION, v);
            }
            let resp = tx.send_request(req.body(Full::new(Bytes::from(body.to_owned()))).unwrap()).await.unwrap();
            let status = resp.status().as_u16();
            let b = resp.into_body().collect().await.unwrap().to_bytes();
            (status, if b.is_empty() { Value::Null } else { serde_json::from_slice(&b).unwrap() })
        }

        async fn call(&self, method: &str, version: Option<&str>, body: &str) -> (u16, Value) {
            self.call_at(method, api::STATUS_PATH, version, body).await
        }

        async fn status(&self) -> (u16, Value) {
            self.call("GET", Some(VERSION), "").await
        }
    }

    fn has_error(lines: &[String], parts: &[&str]) -> bool {
        lines.iter().any(|l| l.starts_with("E ") && parts.iter().all(|p| l.contains(p)))
    }

    fn write_control(root: &Path, version: &str) {
        let info = root.join("opt/lib/opkg/info");
        std::fs::create_dir_all(&info).unwrap();
        std::fs::write(info.join("firc.control"), format!("Package: firc\nVersion: {version}\n")).unwrap();
    }

    fn script(path: &Path, body: &str) {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).unwrap();
        }
        let src = path.with_extension("src");
        std::fs::write(&src, format!("#!/bin/sh\nset -eu\n{body}\n")).unwrap();
        let status = std::process::Command::new("install")
            .arg("-m755")
            .arg(&src)
            .arg(path)
            .status()
            .unwrap();
        assert!(status.success());
        let _ = std::fs::remove_file(&src);
    }

    fn ready_root(root: &Path) {
        write_control(root, "0.10.0-1");
        std::fs::create_dir_all(root.join("opt/etc/firc")).unwrap();
        std::fs::write(root.join("opt/etc/firc/firc.conf"), "").unwrap();
    }

    fn write_owner(data: &Path, owner: &str) {
        std::fs::write(data, format!("{{\"schema\":1,\"owner\":\"{owner}\"}}")).unwrap();
    }

    fn fifo(path: &Path) {
        use std::os::unix::ffi::OsStrExt;
        let raw = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: валидный C-путь, память не сохраняется.
        assert_eq!(0, unsafe { libc::mkfifo(raw.as_ptr(), 0o600) });
    }

    /// Слушает ли этот процесс сокет по пути `path`. `/proc/net/unix` даёт inode
    /// слушателя, `/proc/self/fd` — открыт ли он здесь. `connect` не годится: в общем
    /// процессе тестов другой тест может форкнуть команду, и до `exec` она наследует
    /// CLOEXEC-дескриптор слушателя, принимая соединение на мгновение.
    fn self_listens(path: &Path) -> bool {
        let path = path.to_string_lossy().into_owned();
        let unix = std::fs::read_to_string("/proc/net/unix").unwrap();
        let inodes: Vec<String> = unix
            .lines()
            .skip(1)
            .filter_map(|line| {
                let cols: Vec<&str> = line.split_whitespace().collect();
                (cols.get(3) == Some(&"00010000") && cols.get(7).is_some_and(|p| *p == path.as_str()))
                    .then(|| format!("socket:[{}]", cols[6]))
            })
            .collect();
        if inodes.is_empty() {
            return false;
        }
        std::fs::read_dir("/proc/self/fd").unwrap().flatten().any(|entry| {
            std::fs::read_link(entry.path())
                .ok()
                .is_some_and(|link| inodes.iter().any(|inode| link == std::path::Path::new(inode)))
        })
    }

    fn dead(pid: u32) -> bool {
        // SAFETY: kill с сигналом 0 не разыменовывает память.
        let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
        rc != 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
    }

    fn exclusive_body(holder: &Option<String>) -> Value {
        match holder {
            Some(holder) => json!({"group": "routing", "holder": holder}),
            None => json!({"group": "routing"}),
        }
    }

    fn exclusive_rules(fake: &FakeCore, holder: Arc<std::sync::Mutex<Option<String>>>) {
        fake.rule("GET", "/exclusive", 200, exclusive_body(&holder.lock().unwrap()));
        let f = fake.clone();
        let h = Arc::clone(&holder);
        fake.on("POST", "/exclusive", move |_| {
            let mut guard = h.lock().unwrap();
            let (status, body) = match guard.as_deref() {
                None => {
                    *guard = Some("firc".into());
                    (204, json!(null))
                }
                Some("firc") => (204, json!(null)),
                Some(name) => {
                    let mut body = json!({"code": "conflict", "message": format!("включён модуль {name}")});
                    if name == "shoes" {
                        body["details"] = json!({"holder": name});
                    }
                    (409, body)
                }
            };
            f.rule("GET", "/exclusive", 200, exclusive_body(&guard));
            f.rule("POST", "/exclusive", status, body);
        });
        let f = fake.clone();
        let h = Arc::clone(&holder);
        fake.on("DELETE", "/exclusive", move |_| {
            *h.lock().unwrap() = None;
            f.rule("GET", "/exclusive", 200, exclusive_body(&None));
            f.rule("DELETE", "/exclusive", 204, json!(null));
        });
        fake.rule("DELETE", "/exclusive", 204, json!(null));
    }

    // B39. Старый файл сокета снимается; сокет 0600; порядок `connected` → `ready`;
    // готовность модуля не ждёт пакета FIRC.
    #[tokio::test]
    async fn firc_b39_start_order_socket_and_absent_status() {
        let h = H::new("b39start").await;
        std::fs::write(h.sock(), b"old").unwrap();
        let (tx, mut seen) = mpsc::unbounded_channel();
        let sock = h.sock();
        h.fake.on("POST", "/ready", move |_| {
            let m = std::fs::metadata(&sock).ok().map(|m| (m.file_type().is_socket(), m.permissions().mode() & 0o777));
            let _ = tx.send(m);
        });
        let m = h.started().await;
        assert_eq!(seen.recv().await.unwrap(), Some((true, 0o600)));
        let got: Vec<(String, String)> = h.fake.requests().into_iter().map(|r| (r.method, r.path)).collect();
        let want = [("GET", "/events"), ("POST", "/ready")];
        assert_eq!(got, want.map(|(m, p)| (m.to_owned(), p.to_owned())));
        assert_eq!(h.fake.requests()[1].body, json!({ "version": VERSION, "contract": awgm_proto::CONTRACT }));
        assert!(!h.data().exists(), "файл данных не создаётся при старте");
        let (st, v) = h.status().await;
        assert_eq!(st, 200, "{v}");
        assert_eq!(
            v,
            json!({
                "state": "absent",
                "minVersion": MINIMUM_VERSION,
                "owner": "user",
                "running": false,
                "op": {"busy": false},
            })
        );
        assert!(self_listens(&h.sock()), "до остановки модуль слушает сокет");
        assert_eq!(m.stop().await, exit::OK);
        assert!(h.sock().exists(), "файл сокета снимает ядро");
        assert!(!self_listens(&h.sock()), "слушающий сокет модуля закрыт");
    }

    // B39. Состояние пакета читается в момент запроса: готовый пакет, версия ниже той, что нужна
    // запуску (B35), и бинарь без пакета; модуль остаётся готовым и не меняет файл данных.
    // Мутация: статус сверяет с "0.9.1" → красный.
    #[tokio::test]
    async fn firc_b39_status_reports_package_states_without_stopping_module() {
        let h = H::new("b39pkg").await;
        let m = h.started().await;
        let root = h.package_root();
        write_control(&root, "0.10.0-1");
        let (st, v) = h.status().await;
        assert_eq!(st, 200, "{v}");
        assert_eq!(
            v,
            json!({
                "state": "ready",
                "version": "0.10.0-1",
                "minVersion": MINIMUM_VERSION,
                "owner": "user",
                "running": false,
                "op": {"busy": false},
            })
        );
        write_control(&root, "0.9.2-1");
        let (st, v) = h.status().await;
        assert_eq!(st, 200, "{v}");
        assert_eq!(v["state"], "unsupported");
        assert_eq!(v["version"], "0.9.2-1");
        assert!(v["reason"].as_str().unwrap().contains("0.9.2-1"), "{v}");
        std::fs::remove_dir_all(root.join("opt/lib/opkg/info")).unwrap();
        std::fs::create_dir_all(root.join("opt/sbin")).unwrap();
        std::fs::write(root.join("opt/sbin/fircd"), b"x").unwrap();
        let (st, v) = h.status().await;
        assert_eq!(st, 200, "{v}");
        assert_eq!(v["state"], "unsupported");
        assert!(v.get("version").is_none(), "{v}");
        assert!(v["reason"].as_str().unwrap().contains("opt/sbin/fircd"), "{v}");
        assert!(!h.data().exists());
        assert!(!m.task.is_finished(), "модуль должен оставаться готовым");
        assert_eq!(m.stop().await, exit::OK);
    }

    // B39. Ошибка чтения установки — 500 `internal` в формате контракта; модуль жив.
    #[tokio::test]
    async fn firc_b39_status_read_error_is_internal_and_module_stays_ready() {
        let h = H::new("b39err").await;
        let root = h.package_root();
        std::fs::create_dir_all(root.join("opt/lib/opkg")).unwrap();
        std::fs::write(root.join("opt/lib/opkg/info"), b"not a directory").unwrap();
        let m = h.started().await;
        let (st, v) = h.status().await;
        assert_eq!(st, 500, "{v}");
        assert_eq!(v["code"], "internal");
        assert!(v["message"].as_str().unwrap().contains("opt/lib/opkg/info"), "{v}");
        assert!(!m.task.is_finished());
        assert_eq!(m.stop().await, exit::OK);
    }

    // B9/B39. Несовпадение версии ядра — 409; неизвестный путь и метод — в форме контракта.
    #[tokio::test]
    async fn firc_b39_version_header_and_fallbacks() {
        let h = H::new("b39http").await;
        let m = h.started().await;
        for version in [Some("0.0.0"), None] {
            let (st, v) = h.call("GET", version, "").await;
            assert_eq!((st, v["code"].as_str()), (409, Some("version_mismatch")), "{version:?}: {v}");
        }
        let (st, v) = h.call_at("POST", api::STATUS_PATH, Some(VERSION), "").await;
        assert_eq!((st, v["code"].as_str()), (405, Some("method_not_allowed")), "{v}");
        let (st, v) = h.call_at("GET", "/api/m/firc/nope", Some(VERSION), "").await;
        assert_eq!((st, v["code"].as_str()), (404, Some("not_found")), "{v}");
        assert_eq!(m.stop().await, exit::OK);
    }

    // B10 (Q1), B39. 409 на `ready` — 78; иной отказ `ready` — 75; оба с текстом `E`.
    #[tokio::test]
    async fn firc_b39_ready_refusals_codes() {
        for (status, want, part) in [(409, exit::CONFIG, "version_mismatch"), (500, exit::CORE_GONE, "internal")] {
            let h = H::new("b39ready").await;
            h.fake.rule("POST", "/ready", status, json!({"code": part, "message": "отказ"}));
            awgm_proto::log::take_lines();
            let m = h.spawn();
            assert_eq!(m.task.await.unwrap(), want, "status {status}");
            let lines = awgm_proto::log::take_lines();
            assert!(has_error(&lines, &[part]), "{lines:?}");
        }
    }

    // B6/B39. Поток событий не восстановился — 75 с текстом `E`; обрыв до `ready` тоже 75.
    #[tokio::test]
    async fn firc_b39_core_gone_exits_75() {
        let h = H::new("b39gone").await;
        let m = h.started().await;
        awgm_proto::log::take_lines();
        h.fake.refuse_events(true);
        h.fake.drop_events();
        assert_eq!(m.task.await.unwrap(), exit::CORE_GONE);
        let lines = awgm_proto::log::take_lines();
        assert!(has_error(&lines, &["поток событий ядра оборвался и не восстановился"]), "{lines:?}");
        assert_eq!(h.count("GET", "/events"), 2);

        let h = H::new("b39gone-start").await;
        h.fake.refuse_events(true);
        awgm_proto::log::take_lines();
        let m = h.spawn();
        assert_eq!(m.task.await.unwrap(), exit::CORE_GONE);
        assert!(has_error(&awgm_proto::log::take_lines(), &["поток событий ядра оборвался и не восстановился"]));
        assert_eq!(h.count("POST", "/ready"), 0);
    }

    // B8/B39. Битый или более новый файл данных — 78, файл не тронут, копий нет, сокета нет.
    #[tokio::test]
    async fn firc_b39_corrupt_or_newer_data_exits_78_untouched() {
        let h = H::new("b39data").await;
        let path = h.data().to_string_lossy().into_owned();
        for (bytes, parts) in [
            (&br#"{"schema":1"#[..], vec![path.as_str(), "строка 1"]),
            (&br#"{"schema":1,"note":"x"}"#[..], vec![path.as_str(), "note"]),
            (&br#"{"schema":2}"#[..], vec![path.as_str(), "schema 2"]),
            (&br#"{}"#[..], vec![path.as_str(), "нет поля schema"]),
        ] {
            std::fs::write(h.data(), bytes).unwrap();
            awgm_proto::log::take_lines();
            let get = |k: &str| h.env.get(k).cloned();
            assert_eq!(run_at(h.package_root(), get, std::future::pending()).await, exit::CONFIG);
            let lines = awgm_proto::log::take_lines();
            assert!(has_error(&lines, &parts), "{lines:?}");
            assert_eq!(std::fs::read(h.data()).unwrap(), bytes);
            let names: Vec<_> = std::fs::read_dir(h.d.join("data")).unwrap().map(|e| e.unwrap().file_name()).collect();
            assert_eq!(names, ["firc.json"]);
            assert!(!h.sock().exists());
        }
        assert_eq!(h.fake.requests(), vec![]);
    }

    // B11/B39. Нет переменной окружения — 78 с её именем.
    #[tokio::test]
    async fn firc_b39_missing_env_exits_78() {
        let h = H::new("b39env").await;
        awgm_proto::log::take_lines();
        let get = |k: &str| if k == ev::MODULE_SOCK { None } else { h.env.get(k).cloned() };
        assert_eq!(run_at(h.package_root(), get, std::future::pending()).await, exit::CONFIG);
        let lines = awgm_proto::log::take_lines();
        assert!(has_error(&lines, &[ev::MODULE_SOCK]), "{lines:?}");
        assert_eq!(h.fake.requests(), vec![]);
        // Файл данных при отсутствии переменной ещё не создаётся.
        assert!(!h.data().exists());
    }

    // B39. Манифест: имя, бинарь, схема, группа, пустые права/ресурсы/меню/потоки.
    #[test]
    fn firc_b39_manifest_is_valid_and_minimal() {
        let src = include_bytes!("../manifest.json");
        let m = Manifest::parse(&stamp(src, VERSION).unwrap()).unwrap();
        assert_eq!(m.name.as_str(), NAME);
        assert_eq!(m.version, VERSION);
        assert_eq!(m.bin, env!("CARGO_PKG_NAME"));
        assert_eq!(m.capabilities, Vec::<Capability>::new());
        assert_eq!(m.resources, [RESOURCE_STATUS]);
        assert!(m.streams.is_empty());
        assert!(m.public.is_empty());
        assert!(m.menu.is_empty());
        assert!(m.ui.routes.is_empty());
        assert_eq!(m.schema, FIRC_SCHEMA);
        let x = m.exclusive.unwrap();
        assert_eq!(x.group, "routing");
        assert!(x.locks.is_empty());
    }

    /// Макросы печати мимо `log.rs`: имя с `!(` (в тексте теста имён с `!(` нет).
    fn prints(code: &str) -> Vec<&'static str> {
        ["println", "eprintln", "print", "eprint", "dbg"].into_iter().filter(|m| code.contains(&format!("{m}!("))).collect()
    }

    // Печать — только через `log.rs` (global constraints). Мутация: `eprintln!` в `api.rs` → красный.
    #[test]
    fn firc_b39_prints_only_via_log() {
        assert_eq!(prints(&format!("let x = 1; {}!(\"{{x}}\");", "dbg")), ["dbg"]);
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut seen = 0;
        for e in std::fs::read_dir(&src).unwrap() {
            let p = e.unwrap().path();
            if p.extension().is_some_and(|x| x == "rs") && !p.ends_with("log.rs") {
                assert_eq!(prints(&std::fs::read_to_string(&p).unwrap()), Vec::<&str>::new(), "{}", p.display());
                seen += 1;
            }
        }
        assert!(seen > 0, "{}", src.display());
    }

    // B39: статус не мешает событиям ядра; неизвестные события игнорируются без чтения таблиц.
    #[tokio::test]
    async fn firc_b39_ignores_unrelated_events() {
        let h = H::new("b39ev").await;
        let m = h.started().await;
        let start = h.fake.requests().len();
        h.fake.emit(CoreEvent::IfaceChanged { id: "Wireguard2".into(), hook: HookName::IfCreated });
        h.fake.emit(CoreEvent::Viewers { present: true });
        // События дойдут до модуля; после них он по-прежнему отвечает на статус.
        assert_eq!(h.status().await.0, 200);
        assert_eq!(h.fake.requests().len(), start, "события и статус не ходят в ядро");
        assert_eq!(m.stop().await, exit::OK);
    }
    fn install_default_scripts(h: &H) -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
        let root = h.package_root();
        let args = h.d.join("args.log");
        let s99 = h.d.join("s99.log");
        let proc = h.d.join("proc.log");
        let fircd = format!(
            "printf '%s\\n' \"$$ $*\" >> '{}'\n\
             case \" $* \" in\n\
               *\" --release \"*) printf '%s\\n' \"release $$\" >> '{}'; exit 0 ;;\n\
             esac\n\
             printf '%s\\n' \"start $$\" >> '{}'\n\
             printf '1' >&3\n\
             exec 3>&-\n\
             trap 'printf \"%s\\n\" \"term $$\" >> \"{}\"; exit 0' TERM\n\
             while :; do sleep 0.05; done",
            args.display(),
            proc.display(),
            proc.display(),
            proc.display()
        );
        script(&root.join("opt/bin/fircd"), &fircd);
        let init = format!(
            "printf '%s\\n' \"$*\" >> '{}'\nexit 0",
            s99.display()
        );
        script(&root.join("opt/etc/init.d/S99firc"), &init);
        (args, s99, proc)
    }

    fn first_pid(args: &std::path::Path) -> u32 {
        std::fs::read_to_string(args)
            .unwrap()
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .next()
            .unwrap()
            .parse()
            .unwrap()
    }

    // B7/B9/B32/B37: старт модуля приводит систему к желаемому состоянию до
    // `POST /ready`: проверяет право /exclusive, ставит метку и запускает fircd;
    // SIGTERM останавливает принадлежащий процесс и выходит 0.
    #[tokio::test]
    async fn firc_d2_start_converges_before_ready_and_stops_child_on_sigterm() {
        let h = H::new("d2-converge").await;
        ready_root(&h.package_root());
        write_owner(&h.data(), "awgm");
        let (args, _s99, proc) = install_default_scripts(&h);
        let holder = Arc::new(std::sync::Mutex::new(Some("firc".to_owned())));
        exclusive_rules(&h.fake, holder);
        let started_before_ready = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = Arc::clone(&started_before_ready);
        let args_hook = args.clone();
        h.fake.on("POST", "/ready", move |_| {
            let text = std::fs::read_to_string(&args_hook).unwrap_or_default();
            if text.contains("--ready-fd 3") {
                flag.store(true, std::sync::atomic::Ordering::Release);
            }
        });
        let m = h.started().await;
        assert!(started_before_ready.load(std::sync::atomic::Ordering::Acquire), "fircd должен стартовать до ready");
        let requests = h.fake.requests();
        let get_ex = requests.iter().position(|r| r.method == "GET" && r.path == "/exclusive").expect("GET /exclusive");
        let ready = requests.iter().position(|r| r.method == "POST" && r.path == "/ready").expect("POST /ready");
        assert!(get_ex < ready, "право проверено до ready");
        let (st, v) = h.status().await;
        assert_eq!(st, 200, "{v}");
        assert_eq!(v["owner"], "awgm");
        assert_eq!(v["running"], true);
        assert!(h.package_root().join("opt/etc/firc/disabled").exists());
        let pid = first_pid(&args);
        assert!(!dead(pid));
        assert_eq!(m.stop().await, exit::OK);
        assert!(dead(pid), "принадлежащий fircd остановлен при выходе");
        let raw: Value = serde_json::from_slice(&std::fs::read(h.data()).unwrap()).unwrap();
        assert_eq!(raw["owner"], "awgm");
        assert!(std::fs::read_to_string(proc).unwrap().contains("start"));
    }

    // B9/B39: сбой запуска fircd на старте не мешает готовности Rust-модуля:
    // ready уходит, статус показывает ошибку и running=false.
    #[tokio::test]
    async fn firc_d2_convergence_failure_keeps_module_ready_and_reports_error() {
        let h = H::new("d2-converge-fail").await;
        ready_root(&h.package_root());
        write_owner(&h.data(), "awgm");
        script(&h.package_root().join("opt/bin/fircd"), "exit 7");
        let holder = Arc::new(std::sync::Mutex::new(Some("firc".to_owned())));
        exclusive_rules(&h.fake, holder);
        let m = h.started().await;
        let (st, v) = h.status().await;
        assert_eq!(st, 200, "{v}");
        assert_eq!(v["owner"], "awgm");
        assert_eq!(v["running"], false);
        assert!(v["lastError"].as_str().unwrap().contains("fircd не готов"), "{v}");
        assert!(h.package_root().join("opt/etc/firc/disabled").exists());
        assert_eq!(m.stop().await, exit::OK);
    }

    // D2/B32/B36: HTTP-ручки adopt/return, статус владельца и процесса,
    // инвалидации firc.status; возврат подтверждает --release (не --purge) и
    // запускает S99firc; метод на ручке — 405.
    #[tokio::test]
    async fn firc_d2_adopt_return_endpoints_status_and_invalidation() {
        let h = H::new("d2-adopt-return").await;
        ready_root(&h.package_root());
        let (args, s99, proc) = install_default_scripts(&h);
        let holder = Arc::new(std::sync::Mutex::new(None));
        exclusive_rules(&h.fake, holder.clone());
        let m = h.started().await;

        let (st, v) = h.call_at("POST", "/api/m/firc/adopt", Some(VERSION), "").await;
        assert_eq!((st, v), (204, Value::Null));
        let (st, status) = h.status().await;
        assert_eq!(st, 200, "{status}");
        assert_eq!(status["owner"], "awgm");
        assert_eq!(status["running"], true);
        let raw: Value = serde_json::from_slice(&std::fs::read(h.data()).unwrap()).unwrap();
        assert_eq!(raw["owner"], "awgm");
        assert!(h.package_root().join("opt/etc/firc/disabled").exists());
        assert_eq!(holder.lock().unwrap().as_deref(), Some("firc"));
        assert!(std::fs::read_to_string(&s99).unwrap().lines().any(|l| l == "stop"));
        let pid = first_pid(&args);
        assert!(!dead(pid));
        assert!(h.fake.requests().iter().any(|r| {
            r.method == "POST" && r.path == "/events" && r.body["resource"] == RESOURCE_STATUS && r.body["reason"] == "adopt"
        }));

        let (st, v) = h.call_at("GET", "/api/m/firc/adopt", Some(VERSION), "").await;
        assert_eq!((st, v["code"].as_str()), (405, Some("method_not_allowed")), "{v}");

        let (st, v) = h.call_at("POST", "/api/m/firc/return", Some(VERSION), "").await;
        assert_eq!((st, v), (204, Value::Null));
        let (st, status) = h.status().await;
        assert_eq!(st, 200, "{status}");
        assert_eq!(status["owner"], "user");
        assert_eq!(status["running"], false);
        let raw: Value = serde_json::from_slice(&std::fs::read(h.data()).unwrap()).unwrap();
        assert_eq!(raw["owner"], "user");
        assert!(!h.package_root().join("opt/etc/firc/disabled").exists());
        assert_eq!(*holder.lock().unwrap(), None);
        assert!(dead(pid));
        let args_text = std::fs::read_to_string(&args).unwrap();
        let release = args_text.lines().nth(1).expect("второй вызов fircd — release");
        assert!(release.contains("--config") && release.contains("--release"), "{release}");
        assert!(!release.contains("--purge"), "{release}");
        let s99_text = std::fs::read_to_string(&s99).unwrap();
        assert!(s99_text.lines().any(|l| l == "start"), "{s99_text}");
        assert!(std::fs::read_to_string(proc).unwrap().contains("term"));
        assert!(h.fake.requests().iter().any(|r| {
            r.method == "POST" && r.path == "/events" && r.body["resource"] == RESOURCE_STATUS && r.body["reason"] == "return"
        }));
        assert_eq!(m.stop().await, exit::OK);
    }

    // B9/B32/B33: отказы операций до изменений возвращают коды контракта и не
    // трогают пакет/систему.
    #[tokio::test]
    async fn firc_d2_operation_refusals_map_to_contract_errors() {
        let h = H::new("d2-refusals").await;
        let m = h.started().await;
        for (path, status, code) in [
            ("/api/m/firc/adopt", 409, "firc.not_ready"),
            ("/api/m/firc/return", 409, "firc.owner_user"),
            ("/api/m/firc/enable", 409, "firc.owner_user"),
            ("/api/m/firc/disable", 409, "firc.owner_user"),
            ("/api/m/firc/restart", 409, "firc.owner_user"),
        ] {
            let (st, v) = h.call_at("POST", path, Some(VERSION), "").await;
            assert_eq!((st, v["code"].as_str()), (status, Some(code)), "{path}: {v}");
            assert!(v["message"].is_string(), "{v}");
        }
        assert!(!h.data().exists());
        let start = h.fake.requests().iter().filter(|r| r.path == "/exclusive").count();
        assert_eq!(start, 0, "отказы до проверок системы не ходят в /exclusive");
        let (st, v) = h.status().await;
        assert_eq!(st, 200, "{v}");
        assert_eq!(v["owner"], "user");
        assert_eq!(v["running"], false);
        assert_eq!(v["op"]["busy"], false);
        assert!(v["op"]["error"].as_str().unwrap().contains("FIRC не передан"), "{v}");
        assert_eq!(v["lastError"], v["op"]["error"]);
        assert_eq!(m.stop().await, exit::OK);
    }

    // B33/B32: обрыв HTTP-клиента не отменяет начатую операцию adopt; вторая
    // операция, пока первая держит OpLock, получает 409 firc.busy и ничего не
    // меняет; после освобождения операция доходит до конца.
    #[tokio::test]
    async fn firc_b33_http_disconnect_does_not_cancel_and_second_is_busy() {
        let h = H::new("d2-disconnect").await;
        ready_root(&h.package_root());
        let (args, s99, _proc) = install_default_scripts(&h);
        let armed = h.d.join("armed");
        let release = h.d.join("release");
        fifo(&armed);
        fifo(&release);
        // Держим O_RDWR до завершения adopt: иначе при закрытии последнего
        // дескриптора записанный байт теряется, а `read` скрипта блокируется на
        // открытии FIFO без писателя.
        let mut release_writer = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&release)
            .unwrap();
        let slow_s99 = format!(
            "printf '%s\\n' \"$*\" >> '{}'\n\
             case \"$1\" in\n\
               stop) printf x > '{}'; read _ < '{}' ;;\n\
             esac\n\
             exit 0",
            s99.display(),
            armed.display(),
            release.display()
        );
        script(&h.package_root().join("opt/etc/init.d/S99firc"), &slow_s99);
        let holder = Arc::new(std::sync::Mutex::new(None));
        exclusive_rules(&h.fake, holder.clone());
        let m = h.started().await;

        let armed_reader = tokio::task::spawn_blocking(move || {
            use std::io::Read;
            let mut byte = [0u8; 1];
            std::fs::File::open(&armed).unwrap().read_exact(&mut byte).unwrap();
        });
        let mut stream = tokio::net::UnixStream::connect(h.sock()).await.unwrap();
        {
            use tokio::io::AsyncWriteExt;
            let request = format!(
                "POST /api/m/firc/adopt HTTP/1.1\r\nHost: localhost\r\n{HEADER_CORE_VERSION}: {VERSION}\r\nContent-Length: 0\r\n\r\n"
            );
            stream.write_all(request.as_bytes()).await.unwrap();
        }
        armed_reader.await.unwrap();

        // Клиент оборвал соединение (сокет закрыт), пока adopt ждёт завершения
        // S99firc stop.
        drop(stream);
        let (st, v) = h.call_at("POST", "/api/m/firc/enable", Some(VERSION), "").await;
        assert_eq!((st, v["code"].as_str()), (409, Some("firc.busy")), "{v}");
        assert!(!std::fs::read_to_string(&s99).unwrap().contains("start"));
        assert!(!std::fs::read_to_string(&args).map(|t| t.contains("--ready-fd 3")).unwrap_or(false));

        let (tx, mut rx) = mpsc::unbounded_channel();
        h.fake.on("POST", "/events", move |r| {
            if r.body["resource"] == RESOURCE_STATUS && r.body["reason"] == "adopt" {
                let _ = tx.send(());
            }
        });
        use std::io::Write;
        release_writer.write_all(b"x\n").unwrap();
        release_writer.flush().unwrap();
        rx.recv().await.expect("adopt должен завершиться после обрыва клиента");
        drop(release_writer);
        let (st, status) = h.status().await;
        assert_eq!(st, 200, "{status}");
        assert_eq!(status["owner"], "awgm");
        assert_eq!(status["running"], true);
        assert!(std::fs::read_to_string(&args).unwrap().contains("--ready-fd 3"));
        assert_eq!(holder.lock().unwrap().as_deref(), Some("firc"));
        let raw: Value = serde_json::from_slice(&std::fs::read(h.data()).unwrap()).unwrap();
        assert_eq!(raw["owner"], "awgm");
        assert_eq!(m.stop().await, exit::OK);
    }

}
