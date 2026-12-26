//! Тестовый стенд интеграции пакетных операций FIRC (B31, B33): корень роутера с
//! установкой opkg, подставными `opkg`, `awgm-fetch`, `fircd` и `S99firc`.
//!
//! Подставной `opkg` воспроизводит сценарии установки/удаления пакета вместе с
//! `postinst`/`prerm`: `postinst` зовёт `S99firc restart`, который не поднимает
//! демон при метке `disabled`; `prerm` останавливает службу, чистит состояние и
//! метку, но оставляет конфигурацию. Любой шаг можно заменить failure injection.

#![cfg(test)]

use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use awgm_devkit::TmpDir;
use awgm_proto::core::Core;
use awgm_proto::testkit::FakeCore;
use awgm_store::StoreHandle;
use serde_json::json;

use crate::data::{Data, Owner, FIRC_SCHEMA};
use crate::manager::{Failure, Manager, Timings};
use crate::oplock::OpLock;
use crate::pkgmanager::PackageManager;

pub use crate::package_support::{gz, ipk_bytes, record};

pub struct Fx {
    pub d: TmpDir,
    pub root: PathBuf,
    /// Открытые пишущие концы FIFO-сигналов: чтение ждёт байт, а не конец файла.
    holds: std::sync::Mutex<Vec<fs::File>>,
}

impl Fx {
    pub fn new(name: &str) -> Self {
        let d = TmpDir::new(&format!("pkgfx-{name}"));
        let root = d.join("root");
        crate::package_support::init_fixture(&d, &root);
        Self {
            d,
            root,
            holds: std::sync::Mutex::new(Vec::new()),
        }
    }

    pub fn fetch(&self) -> PathBuf {
        self.d.join("awgm-fetch")
    }

    /// Делает вид, что пакет firc указанной версии уже установлен со своими файлами и
    /// конфигурацией по умолчанию.
    pub fn installed(&self, version: &str) -> &Self {
        crate::package_support::install_package_tree(&self.d, &self.root, version);
        self
    }

    pub fn published(&self, version: &str) -> &Self {
        self.write("available.version", version);
        crate::package_support::publish_feed(&self.d, &self.root, version);
        self
    }

    pub fn with_mark(&self) -> &Self {
        self.root_write("opt/etc/firc/disabled", "");
        self
    }

    pub fn has_mark(&self) -> bool {
        self.root.join("opt/etc/firc/disabled").exists()
    }

    pub fn write(&self, name: &str, body: impl AsRef<[u8]>) -> PathBuf {
        let path = self.d.join(name);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&path, body).unwrap();
        path
    }

    pub fn root_write(&self, relative: &str, body: impl AsRef<[u8]>) -> PathBuf {
        let path = self.root.join(relative);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&path, body).unwrap();
        path
    }

    pub fn root_read(&self, relative: &str) -> String {
        fs::read_to_string(self.root.join(relative)).unwrap_or_default()
    }

    pub fn mark(&self, name: &str) -> &Self {
        self.write(name, "");
        self
    }

    fn lines(&self, name: &str) -> Vec<String> {
        fs::read_to_string(self.d.join(name))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    pub fn opkg_calls(&self) -> Vec<String> {
        self.lines("opkg.calls")
    }

    pub fn fetch_calls(&self) -> Vec<String> {
        self.lines("fetch.calls")
    }

    pub fn s99_calls(&self) -> Vec<String> {
        self.lines("s99.calls")
    }

    pub fn fircd_calls(&self) -> Vec<String> {
        self.lines("fircd.calls")
    }

    pub fn seq(&self) -> Vec<String> {
        self.lines("seq")
    }

    pub fn pids(&self, name: &str) -> Vec<libc::pid_t> {
        self.lines(name)
            .into_iter()
            .filter_map(|l| l.trim().parse().ok())
            .collect()
    }

    /// Создаёт FIFO и пару концов: чтение и запись.
    pub fn fifo(&self, name: &str) -> (fs::File, fs::File) {
        let path = self.d.join(name);
        use std::os::unix::ffi::OsStrExt;
        let raw = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: валидный C-путь, память не сохраняется.
        assert_eq!(0, unsafe { libc::mkfifo(raw.as_ptr(), 0o600) });
        let both = fs::File::options().read(true).write(true).open(&path).unwrap();
        let read = fs::File::open(&path).unwrap();
        let write = fs::File::options().write(true).open(&path).unwrap();
        drop(both);
        (read, write)
    }

    /// Скачивание замирает на воротах; `started` получает байт, когда загрузчик дошёл до
    /// ожидания. Возвращает (чтение `started`, чтение `done`, запись `gate`).
    pub fn hold_fetch(&self) -> (fs::File, fs::File, fs::File) {
        let (started, started_w) = self.fifo("fetch.started");
        let (done, done_w) = self.fifo("fetch.done");
        let (gate_r, gate_w) = self.fifo("fetch.gate");
        drop(gate_r);
        self.holds.lock().unwrap().extend([started_w, done_w]);
        (started, done, gate_w)
    }

    /// Установка `opkg install` замирает на воротах.
    pub fn hold_install(&self) -> (fs::File, fs::File, fs::File) {
        let (started, started_w) = self.fifo("install.started");
        let (done, done_w) = self.fifo("install.done");
        let (gate_r, gate_w) = self.fifo("opkg.install-gate");
        drop(gate_r);
        self.holds.lock().unwrap().extend([started_w, done_w]);
        (started, done, gate_w)
    }
}

impl Drop for Fx {
    fn drop(&mut self) {
        for pid in self.pids("fircd.pids") {
            // SAFETY: pid записан процессом стенда; SIGKILL не разыменовывает память.
            unsafe { let _ = libc::kill(pid, libc::SIGKILL); }
        }
        for pid in self.pids("standalone.pids") {
            // SAFETY: pid записан процессом стенда; SIGKILL не разыменовывает память.
            unsafe {
                let _ = libc::kill(pid, libc::SIGKILL);
                let _ = libc::kill(-pid, libc::SIGKILL);
            }
        }
    }
}

pub fn read_byte(mut f: fs::File) -> u8 {
    use std::io::Read;
    let mut b = [0u8; 1];
    f.read_exact(&mut b).unwrap();
    b[0]
}

pub fn enter_gate(f: &mut fs::File) {
    f.write_all(b"x\n").unwrap();
    f.flush().unwrap();
}


pub struct H {
    pub fx: Fx,
    pub fake: FakeCore,
    pub _store: StoreHandle<Data>,
    pub _crash: tokio::sync::mpsc::UnboundedReceiver<crate::process::ExitInfo>,
    pub manager: Manager,
    pub pm: PackageManager,
    pub lock: Arc<OpLock>,
}

impl Drop for H {
    fn drop(&mut self) {
        self.manager.shutdown_without_release();
    }
}

impl H {
    pub async fn new(name: &str, holder: Option<&str>, installed: Option<&str>, owner: Owner) -> H {
        Self::build(name, holder, installed, owner, true).await
    }

    pub async fn new_without_fetch(name: &str, holder: Option<&str>, installed: Option<&str>, owner: Owner) -> H {
        Self::build(name, holder, installed, owner, false).await
    }

    async fn build(name: &str, holder: Option<&str>, installed: Option<&str>, owner: Owner, with_fetch: bool) -> H {
        let fx = Fx::new(name);
        fs::create_dir_all(fx.d.join("data")).unwrap();
        if let Some(version) = installed {
            fx.installed(version);
        }
        if owner == Owner::Awgm {
            fx.write("data/firc.json", r#"{"schema":1,"owner":"awgm"}"#);
            fx.with_mark();
        }
        fs::create_dir_all(fx.d.join("run")).unwrap();
        let fake = FakeCore::start(&fx.d.join("c.sock")).await;
        let exclusive = match holder {
            Some(name) => json!({"group": "routing", "holder": name}),
            None => json!({"group": "routing"}),
        };
        fake.rule("GET", "/exclusive", 200, exclusive);
        fake.rule("POST", "/exclusive", 204, json!(null));
        fake.rule("DELETE", "/exclusive", 204, json!(null));
        let core = Core::new(fx.d.join("c.sock"), "firc".parse().unwrap());
        let store = awgm_store::load::<Data>(fx.d.join("data/firc.json"), FIRC_SCHEMA, |_| {}).unwrap();
        let lock = Arc::new(OpLock::default());
        let timings = Timings {
            ready_operation: Duration::from_secs(2),
            start_budget: Duration::from_secs(2),
            start_cleanup_reserve: Duration::from_millis(500),
            stop_start_grace: Duration::from_millis(200),
            stop_operation: Duration::from_millis(300),
            stop_shutdown: Duration::from_millis(300),
            shutdown_release_reserve: Duration::from_millis(100),
            shutdown_stop_grace: Duration::from_millis(100),
            release: Duration::from_secs(2),
            stop_standalone: Duration::from_secs(2),
            start_standalone: Duration::from_secs(2),
            kill_grace: Duration::from_millis(300),
        };
        let (manager, crash) = Manager::with_timings(
            fx.root.clone(),
            fx.d.join("run"),
            store.clone(),
            core,
            Arc::clone(&lock),
            tokio::runtime::Handle::current(),
            timings,
        )
        .unwrap();
        let fetch = with_fetch.then(|| fx.fetch());
        let pm = PackageManager::new(
            fx.root.clone(),
            fx.d.join("ipk"),
            fetch,
            manager.clone(),
        )
        .expect("поток пакетных операций");
        H {
            fx,
            fake,
            _store: store,
            _crash: crash,
            manager,
            pm,
            lock,
        }
    }

    pub fn publish_update(&self, version: &str) {
        self.fx.published(version);
        self.fx.write("source.ipk", ipk_bytes(version));
    }

    pub async fn restore_running(&self) {
        let manager = self.manager.clone();
        let started = tokio::task::spawn_blocking(move || manager.package_restore_owned())
            .await
            .unwrap();
        assert_eq!(started, Ok(true));
    }

    pub async fn failed_upgrade(&self) -> Failure {
        let pm = self.pm.clone();
        tokio::task::spawn_blocking(move || pm.upgrade())
            .await
            .unwrap()
            .unwrap_err()
    }

    pub fn conf(&self) -> String {
        self.fx.root_read("opt/etc/firc/firc.conf")
    }

    pub fn assert_config(&self, expected: &str) {
        assert_eq!(self.conf(), expected);
    }

    pub fn assert_control(&self, version: &str) {
        assert_eq!(
            self.fx.root_read("opt/lib/opkg/info/firc.control"),
            format!("Package: firc\nVersion: {version}\n")
        );
    }

    pub fn assert_pkg_absent(&self) {
        assert!(!self.fx.root.join("opt/lib/opkg/info/firc.control").exists());
    }

    /// Метка и владелец AWGM на месте, принадлежащий процесс не запущен.
    pub fn assert_awgm_stopped(&self) {
        assert!(self.fx.has_mark());
        assert_eq!(self.manager.owner(), Owner::Awgm);
        assert!(!self.manager.running());
    }

    /// Барьер очереди инвалидаций: событие `__flush__` доставляется после
    /// всех ранее поставленных в очередь событий (B40, B42).
    pub async fn sync_events(&self) {
        const FLUSH: &str = "__flush__";
        let expected = self.events(FLUSH) + 1;
        self.manager.publish_status(FLUSH);
        self.wait_events(FLUSH, expected).await;
    }

    /// Отказ до принятия: ни команд, ни событий действия.
    pub async fn assert_refused_clean(&self, action: &str) {
        self.sync_events().await;
        assert!(self.fx.opkg_calls().is_empty());
        assert!(self.fx.fetch_calls().is_empty());
        assert_eq!(self.events(&format!("{action}-started")), 0);
        assert_eq!(self.events(action), 0);
    }

    /// Ждёт публикацию `firc.status` с причиной `reason` без опроса.
    pub fn wait_event(&self, reason: &'static str) -> tokio::sync::oneshot::Receiver<()> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let tx = std::sync::Mutex::new(Some(tx));
        self.fake.on("POST", "/events", move |r| {
            if r.body["resource"] == crate::manager::RESOURCE_STATUS
                && r.body["reason"] == reason
                && let Some(tx) = tx.lock().unwrap().take()
            {
                let _ = tx.send(());
            }
        });
        rx
    }

    /// Ждёт асинхронную доставку инвалидаций `firc.status` (B40, B42).
    pub async fn wait_events(&self, reason: &str, expected: usize) {
        crate::testutil::wait_until(|| self.events(reason) >= expected).await;
    }

    pub fn events(&self, reason: &str) -> usize {
        self.fake
            .requests()
            .into_iter()
            .filter(|r| {
                r.method == "POST"
                    && r.path == "/events"
                    && r.body["resource"] == crate::manager::RESOURCE_STATUS
                    && r.body["reason"] == reason
            })
            .count()
    }
}
