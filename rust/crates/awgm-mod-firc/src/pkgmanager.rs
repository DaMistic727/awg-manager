//! Оркестрация пакетных операций FIRC поверх независимого слоя [`PackageOps`]
//! и менеджера жизненного цикла (B27, B31–B33, B36).
//!
//! Одна системная операция держит общий [`crate::oplock::OpLock`] через [`PackageOps`] от
//! проверки предусловий и подготовки ipk (маршрутизация в это время работает)
//! до остановки принадлежащего `fircd`, `opkg` и восстановления службы.
//! Изменяющие операции синхронны; модуль запускает их фоновой задачей, чтобы
//! обрыв HTTP-клиента не отменял начатое (B33).

use std::cell::{Cell, RefCell};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::sync::mpsc;
use std::thread;

use crate::data::Owner;
use crate::log;
use crate::manager::{Failure, Manager, Phase};
use crate::package::{
    MINIMUM_VERSION, PackageInfo, UnsupportedReason, compare_versions, detect,
};
use crate::pkgops::{PackageOpError, PackageOps, Prepared, PreparedUninstall};

/// Каталог для скачанного ipk на роутере: tmpfs, не `AWGM_RUN_DIR` (ядро стирает
/// его после выхода модуля, а `opkg install` может ещё читать ipk). Слой создаёт
/// каталог с правами 0700.
pub const IPK_DIR: &str = "/tmp/awgm-mod-firc-pkg";

/// Итог последней проверки доступной версии пакета в фидах opkg (B4, Q6).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CheckSnapshot {
    pub latest_version: Option<String>,
    pub check_error: Option<String>,
}

impl CheckSnapshot {
    /// Есть ли в фидах версия новее установленной (сравнение версий opkg).
    pub fn update_available(&self, installed: Option<&str>) -> bool {
        match (installed, self.latest_version.as_deref()) {
            (Some(installed), Some(latest)) if !installed.is_empty() && !latest.is_empty() => {
                compare_versions(installed, latest) == std::cmp::Ordering::Less
            }
            _ => false,
        }
    }
}

struct Inner {
    ops: PackageOps,
    manager: Manager,
    root: PathBuf,
    check: Mutex<CheckSnapshot>,
}

struct Job {
    action: crate::oplock::Action,
    reply: mpsc::SyncSender<Result<(), Failure>>,
}

/// Оркестратор пакетных операций FIRC.
#[derive(Clone)]
pub struct PackageManager {
    inner: Arc<Inner>,
    jobs: mpsc::Sender<Job>,
    /// Сериализует только приём операций: вторая во время идущей получает
    /// «занято» сразу, не вставая в очередь за скачиванием (B33).
    accept: Arc<Mutex<()>>,
}

impl PackageManager {
    /// Создаёт оркестратор и его рабочий поток с тем же общим замком, что у
    /// [`Manager`] (`manager.op_lock()`) (B33).
    pub fn new(
        root: PathBuf,
        ipk_dir: PathBuf,
        fetch: Option<PathBuf>,
        manager: Manager,
    ) -> Self {
        let lock = manager.op_lock();
        let ops = PackageOps::new(
            root.clone(),
            ipk_dir,
            root.join("opt/bin/opkg"),
            fetch,
            lock,
        );
        let inner = Arc::new(Inner {
            ops,
            manager,
            root,
            check: Mutex::new(CheckSnapshot::default()),
        });
        let (jobs, rx) = mpsc::channel::<Job>();
        let worker = Arc::clone(&inner);
        thread::Builder::new()
            .name("firc-pkg".to_owned())
            .spawn(move || worker.work(rx))
            .expect("поток пакетных операций");
        Self {
            inner,
            jobs,
            accept: Arc::new(Mutex::new(())),
        }
    }

    /// Принять операцию установки в фоновый поток: ждёт только проверки
    /// предусловий под замком, не скачивания (B31, B33).
    pub fn start_install(&self) -> Result<(), Failure> {
        self.start(crate::oplock::Action::Install)
    }

    pub fn start_upgrade(&self) -> Result<(), Failure> {
        self.start(crate::oplock::Action::Upgrade)
    }

    pub fn start_uninstall(&self) -> Result<(), Failure> {
        self.start(crate::oplock::Action::Uninstall)
    }

    fn start(&self, action: crate::oplock::Action) -> Result<(), Failure> {
        let _accept = self.accept.lock().unwrap_or_else(PoisonError::into_inner);
        if self.inner.manager.op_status().busy {
            let busy = Failure::busy();
            log::warn(format_args!("{}: {}", action_name(action), busy.message));
            return Err(busy);
        }
        let (tx, rx) = mpsc::sync_channel(1);
        self.jobs
            .send(Job { action, reply: tx })
            .map_err(|_| Failure::internal("поток пакетных операций остановлен"))?;
        rx.recv()
            .map_err(|_| Failure::internal("пакетная операция не ответила"))?
    }

    /// Синхронная установка пакета (для фонового потока/тестов; не звать из
    /// задачи рантайма — блокирует до конца операции). Ошибка уже записана в
    /// общий замок (B33).
    pub fn install(&self) -> Result<(), Failure> {
        self.inner.install(|| {})
    }

    pub fn upgrade(&self) -> Result<(), Failure> {
        self.inner.upgrade(|| {})
    }

    pub fn uninstall(&self) -> Result<(), Failure> {
        self.inner.uninstall(|| {})
    }

    /// Проверка версии в фидах opkg без `opkg update` и без изменения системы.
    pub fn check(&self) -> CheckSnapshot {
        let result = self.inner.ops.available_version();
        let snapshot = {
            let mut state = self.inner.check.lock().unwrap_or_else(PoisonError::into_inner);
            match result {
                Ok(version) => {
                    state.latest_version = Some(version);
                    state.check_error = None;
                }
                Err(error) => {
                    state.latest_version = None;
                    state.check_error = Some(error.to_string());
                }
            }
            state.clone()
        };
        if let Some(error) = &snapshot.check_error {
            log::warn(format_args!("проверка версии firc: {error}"));
        }
        self.inner.manager.publish_status("check");
        snapshot
    }

    pub fn check_snapshot(&self) -> CheckSnapshot {
        self.inner
            .check
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl Inner {
    fn work(&self, rx: mpsc::Receiver<Job>) {
        // Канал закрывается вместе с PackageManager: рабочий поток выходит.
        while let Ok(job) = rx.recv() {
            let started = Cell::new(false);
            let reply = job.reply.clone();
            let notify = || {
                started.set(true);
                let _ = reply.send(Ok(()));
            };
            let result = match job.action {
                crate::oplock::Action::Install => self.install(notify),
                crate::oplock::Action::Upgrade => self.upgrade(notify),
                crate::oplock::Action::Uninstall => self.uninstall(notify),
                other => Err(Failure::internal(format!("неизвестная пакетная операция {other:?}"))),
            };
            if !started.get() {
                let failure = match result {
                    Err(failure) => failure,
                    Ok(()) => Failure::internal("операция завершилась без проверки предусловий"),
                };
                let _ = job.reply.send(Err(failure));
            }
        }
    }

    fn precheck_install(&self) -> Result<(), Failure> {
        // Установка из панели допустима при отсутствии пакета (проверяет слой
        // пакетов) и делает AWGM владельцем; прежний владелец не мешает.
        Ok(())
    }

    fn precheck_upgrade(&self) -> Result<(), Failure> {
        if self.manager.owner() != Owner::Awgm {
            return Err(Failure::owner_user("обновление пакета"));
        }
        Ok(())
    }

    fn precheck_uninstall(&self) -> Result<(), Failure> {
        if self.manager.right_held()? {
            return Err(Failure::new(
                409,
                "firc.active",
                "сначала выключите AWGM Route: право группы routing у FIRC",
            ));
        }
        let phase = self.manager.snapshot().phase;
        if matches!(phase, Phase::Starting | Phase::Running | Phase::Stopping) {
            return Err(Failure::new(
                409,
                "firc.active",
                "FIRC работает — сначала остановите AWGM Route",
            ));
        }
        Ok(())
    }

    fn install(&self, on_started: impl FnOnce()) -> Result<(), Failure> {
        self.install_or_upgrade(false, on_started)
    }

    fn upgrade(&self, on_started: impl FnOnce()) -> Result<(), Failure> {
        self.install_or_upgrade(true, on_started)
    }

    fn install_or_upgrade(
        &self,
        upgrade: bool,
        on_started: impl FnOnce(),
    ) -> Result<(), Failure> {
        let action = if upgrade { "upgrade" } else { "install" };
        let started = Cell::new(false);
        let pre_failure = RefCell::new(None);
        let precheck = || -> Result<(), PackageOpError> {
            let checked = if upgrade {
                self.precheck_upgrade()
            } else {
                self.precheck_install()
            };
            match checked {
                Ok(()) => {
                    started.set(true);
                    on_started();
                    Ok(())
                }
                Err(failure) => {
                    let message = failure.message.clone();
                    *pre_failure.borrow_mut() = Some(failure);
                    Err(PackageOpError::Refused(message))
                }
            }
        };

        let prepared = if upgrade {
            self.ops.prepare_upgrade_with(precheck)
        } else {
            self.ops.prepare_install_with(precheck)
        };
        let prepared = match prepared {
            Ok(prepared) => prepared,
            Err(error) => {
                let failure = pre_failure
                    .into_inner()
                    .unwrap_or_else(|| map_package_failure(error));
                self.refuse(action, started.get(), &failure);
                return Err(failure);
            }
        };

        self.change_package(action, upgrade, prepared)
    }

    fn change_package(
        &self,
        action: &str,
        upgrade: bool,
        prepared: Prepared<'_>,
    ) -> Result<(), Failure> {
        let before = detect(&self.root, MINIMUM_VERSION).ok();
        let prev_version = before.as_ref().and_then(installed_version);
        let prev_owner = self.manager.owner();
        let prev_flag = self.manager.disabled_flag();
        let was_running = self.manager.running();

        // B31: метка `disabled` — до остановки и opkg, чтобы postinst/S99 не
        // подняли второй экземпляр. B32: установка из панели делает владельцем AWGM.
        if let Err(failure) = self.manager.set_disabled_flag() {
            return Err(self.abort(action, prepared, failure));
        }
        if prev_owner == Owner::User
            && let Err(mut failure) = self.manager.set_owner(Owner::Awgm)
        {
            if !prev_flag
                && let Err(restore) = self.manager.clear_disabled_flag()
            {
                failure.message = format!("{}; вернуть метку: {}", failure.message, restore.message);
            }
            return Err(self.abort(action, prepared, failure));
        }
        if let Err(failure) = self.manager.stop_owned() {
            return Err(self.abort(action, prepared, failure));
        }

        let (result, mut guard) = prepared.install();
        if let Err(error) = result {
            let mut failure = map_package_failure(error);
            let state = detect(&self.root, MINIMUM_VERSION).ok();
            let old_still_installed = state
                .as_ref()
                .is_some_and(|info| matches!(info, PackageInfo::Ready { version } if Some(version) == prev_version.as_ref()));
            if was_running && old_still_installed {
                match self.manager.restore_owned() {
                    Ok(true) => {}
                    Ok(false) => {
                        failure.message.push_str("; fircd не восстановлен: запуск не разрешён");
                    }
                    Err(restore) => {
                        failure.message.push_str("; восстановление fircd: ");
                        failure.message.push_str(&restore.message);
                    }
                }
            }
            guard.fail(failure.message.clone());
            drop(guard);
            self.refuse_started(action, &failure);
            return Err(failure);
        }

        // B31: после успеха запускаем существующий бинарь, если FIRC должен
        // работать. Для обновления — только если он работал до операции (B37).
        let should_restore = !upgrade || was_running;
        if should_restore {
            match self.manager.restore_owned() {
                Ok(true) => {}
                Ok(false) if upgrade && was_running => {
                    let failure = Failure::new(
                        409,
                        "firc.not_enabled",
                        "fircd не восстановлен после обновления: запуск не разрешён",
                    );
                    guard.fail(failure.message.clone());
                    drop(guard);
                    self.refuse_started(action, &failure);
                    return Err(failure);
                }
                Ok(false) => {}
                Err(failure) => {
                    guard.fail(failure.message.clone());
                    drop(guard);
                    self.refuse_started(action, &failure);
                    return Err(failure);
                }
            }
        }
        drop(guard);
        self.finish(action);
        Ok(())
    }

    fn uninstall(&self, on_started: impl FnOnce()) -> Result<(), Failure> {
        let started = Cell::new(false);
        let pre_failure = RefCell::new(None);
        let precheck = || -> Result<(), PackageOpError> {
            match self.precheck_uninstall() {
                Ok(()) => {
                    started.set(true);
                    on_started();
                    Ok(())
                }
                Err(failure) => {
                    let message = failure.message.clone();
                    *pre_failure.borrow_mut() = Some(failure);
                    Err(PackageOpError::Refused(message))
                }
            }
        };
        let prepared = match self.ops.prepare_uninstall_with(precheck) {
            Ok(prepared) => prepared,
            Err(error) => {
                let failure = pre_failure
                    .into_inner()
                    .unwrap_or_else(|| map_package_failure(error));
                self.refuse("uninstall", started.get(), &failure);
                return Err(failure);
            }
        };
        let prev_owner = self.manager.owner();
        if prev_owner == Owner::Awgm {
            if let Err(failure) = self.manager.set_disabled_flag() {
                return Err(self.abort_uninstall(prepared, failure));
            }
            if let Err(failure) = self.manager.stop_owned() {
                return Err(self.abort_uninstall(prepared, failure));
            }
        }
        let (result, mut guard) = prepared.remove();
        if let Err(error) = result {
            let mut failure = map_package_failure(error);
            let state = detect(&self.root, MINIMUM_VERSION).ok();
            match state {
                Some(PackageInfo::Absent) => {
                    // Пакет уже снят, но opkg завершился ошибкой: владельца и
                    // метку приводим к пользователю, ошибку сохраняем.
                    if let Err(clean) = self.finish_uninstall_ownership(prev_owner) {
                        failure.message.push_str("; ");
                        failure.message.push_str(&clean.message);
                    }
                }
                _ => {
                    if prev_owner == Owner::Awgm
                        && let Err(mark) = self.manager.set_disabled_flag()
                    {
                        failure.message.push_str("; метка disabled: ");
                        failure.message.push_str(&mark.message);
                    }
                }
            }
            guard.fail(failure.message.clone());
            drop(guard);
            self.refuse_started("uninstall", &failure);
            return Err(failure);
        }
        if let Err(failure) = self.finish_uninstall_ownership(prev_owner) {
            guard.fail(failure.message.clone());
            drop(guard);
            self.refuse_started("uninstall", &failure);
            return Err(failure);
        }
        drop(guard);
        self.finish("uninstall");
        Ok(())
    }

    fn finish_uninstall_ownership(&self, previous: Owner) -> Result<(), Failure> {
        if previous == Owner::User {
            return Ok(());
        }
        let mut errors = Vec::new();
        if let Err(error) = self.manager.clear_disabled_flag() {
            errors.push(error.message.clone());
        }
        if let Err(error) = self.manager.set_owner(Owner::User) {
            errors.push(error.message.clone());
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(Failure::internal(format!(
                "удаление пакета завершено, но владелец не приведён к пользователю: {}",
                errors.join("; ")
            )))
        }
    }

    fn abort(&self, action: &str, prepared: Prepared<'_>, failure: Failure) -> Failure {
        let guard = prepared.abort(failure.message.clone());
        drop(guard);
        self.refuse_started(action, &failure);
        failure
    }

    fn abort_uninstall(&self, prepared: PreparedUninstall<'_>, failure: Failure) -> Failure {
        let guard = prepared.abort(failure.message.clone());
        drop(guard);
        self.refuse_started("uninstall", &failure);
        failure
    }

    fn finish(&self, action: &str) {
        self.manager.publish_status(action);
    }

    fn refuse(&self, action: &str, started: bool, failure: &Failure) {
        if started {
            log::error(format_args!("{action}: {}", failure.message));
            self.manager.publish_status(action);
        } else {
            log::warn(format_args!("{action}: {}", failure.message));
        }
    }

    fn refuse_started(&self, action: &str, failure: &Failure) {
        log::error(format_args!("{action}: {}", failure.message));
        self.manager.publish_status(action);
    }
}

fn action_name(action: crate::oplock::Action) -> &'static str {
    match action {
        crate::oplock::Action::Install => "install",
        crate::oplock::Action::Upgrade => "upgrade",
        crate::oplock::Action::Uninstall => "uninstall",
        _ => "операция",
    }
}

fn map_package_failure(error: PackageOpError) -> Failure {
    match error {
        PackageOpError::Busy => Failure::busy(),
        PackageOpError::Refused(message) => {
            Failure::new(409, "firc.not_ready", format!("операция отклонена: {message}"))
        }
        PackageOpError::Update(_)
        | PackageOpError::Info(_)
        | PackageOpError::Fetch(_)
        | PackageOpError::Verify(_)
        | PackageOpError::Install(_)
        | PackageOpError::Uninstall(_)
        | PackageOpError::State(_) => {
            Failure::new(502, "firc.package_failed", error.to_string())
        }
    }
}

fn installed_version(info: &PackageInfo) -> Option<String> {
    match info {
        PackageInfo::Ready { version } => Some(version.clone()),
        PackageInfo::Unsupported(UnsupportedReason::VersionBelowMinimum { version, .. })
            if !version.is_empty() =>
        {
            Some(version.clone())
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::Arc;
    use std::time::Duration;

    use awgm_proto::core::Core;
    use awgm_proto::testkit::FakeCore;
    use awgm_store::StoreHandle;
    use serde_json::json;

    use crate::data::{Data, FIRC_SCHEMA};
    use crate::manager::Timings;
    use crate::oplock::{Action, OpLock, OpStatus};
    use crate::pkgtest::{Fx, enter_gate, read_byte};

    struct H {
        fx: Fx,
        fake: FakeCore,
        _store: StoreHandle<Data>,
        _crash: tokio::sync::mpsc::UnboundedReceiver<crate::process::ExitInfo>,
        manager: Manager,
        pm: PackageManager,
        lock: Arc<OpLock>,
    }

    impl H {
        async fn new(name: &str, holder: Option<&str>, installed: Option<&str>, owner: Owner) -> H {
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
                ready: Duration::from_secs(2),
                release: Duration::from_secs(2),
                stop_standalone: Duration::from_secs(2),
                start_standalone: Duration::from_secs(2),
                stop_grace: Duration::from_millis(300),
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
            let pm = PackageManager::new(
                fx.root.clone(),
                fx.d.join("ipk"),
                Some(fx.fetch()),
                manager.clone(),
            );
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

        fn events(&self, reason: &str) -> usize {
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
        assert_eq!(h.fx.root_read("opt/etc/firc/firc.conf"), "conf: default\n");
        assert_eq!(fs::read_to_string(h.fx.d.join("data/firc.json")).unwrap().matches("awgm").count(), 1);
    }

    // B31/B32: без выбранного движка установка оставляет метку и процесс не поднимает.
    #[tokio::test]
    async fn b31_install_absent_without_right_stays_stopped() {
        let h = H::new("inst-off", None, None, Owner::User).await;
        let pm = h.pm.clone();
        assert_eq!(blocking(move || pm.install()).await, Ok(()));
        assert!(h.fx.has_mark());
        assert_eq!(h.manager.owner(), Owner::Awgm);
        assert!(!h.manager.running());
        assert!(h.fx.pids("fircd.pids").is_empty());
        assert_eq!(h.fx.pids("standalone.pids").len(), 0);
        assert_eq!(h.lock.status(), OpStatus::default());
    }

    // B31/B33: при обновлении скачивание идёт при работающем старом fircd; только после
    // подготовки метка/остановка/opkg и запуск нового; один замок на всю операцию.
    #[tokio::test]
    async fn b31_upgrade_does_not_stop_routing_while_downloading() {
        let h = H::new("upg-running", Some("firc"), Some("0.10.0-1"), Owner::Awgm).await;
        h.fx.published("0.11.0-1");
        h.fx.write("source.ipk", crate::pkgtest::ipk_bytes("0.11.0-1"));
        let manager = h.manager.clone();
        assert_eq!(blocking(move || manager.restore_owned()).await, Ok(true));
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
        assert_eq!(h.fx.root_read("opt/lib/opkg/info/firc.control"), "Package: firc\nVersion: 0.10.0-1\n");

        enter_gate(&mut gate);
        let result = (&mut op).await.unwrap();
        assert_eq!(result, Ok(()), "{result:?}");
        assert_eq!(h.fx.root_read("opt/lib/opkg/info/firc.control"), "Package: firc\nVersion: 0.11.0-1\n");
        assert!(h.manager.running());
        assert_eq!(h.fx.pids("fircd.pids").len(), 2);
        assert_ne!(h.fx.pids("fircd.pids")[1], old_pid);
        assert_eq!(h.lock.status(), OpStatus::default());
        assert!(h.events("upgrade") >= 1, "{:?}", h.fake.requests());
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
        h.fx.published("0.11.0-1");
        h.fx.write("source.ipk", crate::pkgtest::ipk_bytes("0.11.0-1"));
        h.fx.mark("opkg.install-fail");
        let manager = h.manager.clone();
        assert_eq!(blocking(move || manager.restore_owned()).await, Ok(true));
        let pm = h.pm.clone();
        let result = blocking(move || pm.upgrade()).await;
        let error = result.unwrap_err();
        assert!(error.message.contains("install failed"), "{error:?}");
        assert!(error.message.contains("opkg install"), "{error:?}");
        assert_eq!(h.fx.root_read("opt/lib/opkg/info/firc.control"), "Package: firc\nVersion: 0.10.0-1\n");
        assert!(h.manager.running(), "старый fircd должен быть восстановлен");
        assert!(h.fx.has_mark());
        assert_eq!(h.manager.owner(), Owner::Awgm);
        let status = h.lock.status();
        assert!(!status.busy);
        assert!(status.error.as_deref().unwrap().contains("install failed"), "{status:?}");
        assert!(h.events("upgrade") >= 1);
        assert_eq!(h.fx.pids("fircd.pids").len(), 2);
    }

    // B31: opkg с кодом 0, но без установки — отказ, старый fircd возвращён.
    #[tokio::test]
    async fn b31_upgrade_noop_is_error_and_restores_old() {
        let h = H::new("upg-noop", Some("firc"), Some("0.10.0-1"), Owner::Awgm).await;
        h.fx.published("0.11.0-1");
        h.fx.write("source.ipk", crate::pkgtest::ipk_bytes("0.11.0-1"));
        h.fx.mark("opkg.install-noop");
        let manager = h.manager.clone();
        assert_eq!(blocking(move || manager.restore_owned()).await, Ok(true));
        let pm = h.pm.clone();
        let error = blocking(move || pm.upgrade()).await.unwrap_err();
        assert!(error.message.contains("ожидалась 0.11.0-1"), "{error:?}");
        assert!(h.manager.running());
        assert_eq!(h.fx.root_read("opt/lib/opkg/info/firc.control"), "Package: firc\nVersion: 0.10.0-1\n");
        assert!(h.lock.status().error.as_deref().unwrap().contains("0.11.0-1"));
    }

    // B31: частичный успех opkg (файлы и контрол уже новые, код ненулевой) — не
    // запускать новую версию, оставить явную ошибку и остановленный процесс.
    #[tokio::test]
    async fn b31_upgrade_partial_success_leaves_stopped_with_error() {
        let h = H::new("upg-part", Some("firc"), Some("0.10.0-1"), Owner::Awgm).await;
        h.fx.published("0.11.0-1");
        h.fx.write("source.ipk", crate::pkgtest::ipk_bytes("0.11.0-1"));
        h.fx.mark("opkg.fail-after");
        let manager = h.manager.clone();
        assert_eq!(blocking(move || manager.restore_owned()).await, Ok(true));
        let pm = h.pm.clone();
        let error = blocking(move || pm.upgrade()).await.unwrap_err();
        assert!(error.message.contains("install failed after files"), "{error:?}");
        assert_eq!(h.fx.root_read("opt/lib/opkg/info/firc.control"), "Package: firc\nVersion: 0.11.0-1\n");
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
        let conf = h.fx.root_read("opt/etc/firc/firc.conf");
        let pm = h.pm.clone();
        assert_eq!(blocking(move || pm.uninstall()).await, Ok(()));
        assert!(!h.fx.root.join("opt/lib/opkg/info/firc.control").exists());
        assert_eq!(h.fx.root_read("opt/etc/firc/firc.conf"), conf);
        assert_eq!(h.manager.owner(), Owner::User);
        assert!(!h.fx.has_mark());
        assert!(!h.fx.s99_calls().iter().any(|c| c == "args:start"));

        let h = H::new("un-active", Some("firc"), Some("0.10.0-1"), Owner::Awgm).await;
        let pm = h.pm.clone();
        let error = blocking(move || pm.uninstall()).await.unwrap_err();
        assert_eq!((error.status, error.code.as_str()), (409, "firc.active"));
        assert!(h.fx.opkg_calls().is_empty());
        assert!(h.fx.has_mark());
        assert_eq!(h.fx.root_read("opt/lib/opkg/info/firc.control"), "Package: firc\nVersion: 0.10.0-1\n");

        let h = H::new("un-ok", None, Some("0.10.0-1"), Owner::Awgm).await;
        h.fx.root_write("opt/var/lib/firc/rci-token", "secret");
        h.fx.root_write("opt/var/lib/firc/opkgtun", "tun");
        let conf = h.fx.root_read("opt/etc/firc/firc.conf");
        let tunnels = h.fx.root_read("opt/etc/firc/tunnels.yaml");
        let pm = h.pm.clone();
        assert_eq!(blocking(move || pm.uninstall()).await, Ok(()));
        assert!(!h.fx.root.join("opt/lib/opkg/info/firc.control").exists());
        assert_eq!(h.fx.root_read("opt/etc/firc/firc.conf"), conf);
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
        assert_eq!(h.fx.root_read("opt/lib/opkg/info/firc.control"), "Package: firc\nVersion: 0.10.0-1\n");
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
        let pm = h.pm.clone();
        let snap = blocking(move || pm.check()).await;
        assert_eq!(snap.latest_version.as_deref(), Some("0.11.0-1"));
        assert_eq!(snap.check_error, None);
        assert!(snap.update_available(Some("0.10.0-1")));
        assert!(!snap.update_available(Some("0.11.0-1")));
        assert_eq!(h.fx.opkg_calls(), ["args:info firc"]);
        assert!(h.fx.fetch_calls().is_empty());
        assert!(h.fx.has_mark());
        assert_eq!(h.manager.owner(), Owner::Awgm);

        h.fx.mark("opkg.info-fail");
        let pm = h.pm.clone();
        let snap = blocking(move || pm.check()).await;
        assert_eq!(snap.latest_version, None);
        assert!(snap.check_error.as_deref().unwrap().contains("info failed"));
        assert!(!snap.update_available(Some("0.10.0-1")));
        assert_eq!(h.pm.check_snapshot().check_error, snap.check_error);
        assert!(h.events("check") >= 1);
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
        assert!(!h.fx.root.join("opt/lib/opkg/info/firc.control").exists());
        assert!(h.fx.pids("fircd.pids").is_empty());
        assert_eq!(h.lock.status().error.as_deref(), Some(error.message.as_str()));
        assert!(h.events("install") >= 1);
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
        assert_eq!(h.fx.root_read("opt/lib/opkg/info/firc.control"), "Package: firc\nVersion: 0.10.0-1\n");
        assert!(h.fx.has_mark());
        assert_eq!(h.manager.owner(), Owner::Awgm);
        assert!(!h.manager.running());
        assert!(h.fx.pids("fircd.pids").is_empty());
        assert!(h.fx.pids("standalone.pids").is_empty());
        assert_eq!(h.fx.root_read("opt/etc/firc/firc.conf"), "conf: default\n");
        assert!(h.lock.status().error.as_deref().unwrap().contains("install failed after files"));
    }

    // B31/B33: один замок держится и на `opkg install`, и до восстановления fircd;
    // старый процесс остановлен до opkg (его term раньше install), второй вызов busy.
    #[tokio::test]
    async fn b31_lock_held_through_opkg_and_restore() {
        let h = H::new("upg-lock", Some("firc"), Some("0.10.0-1"), Owner::Awgm).await;
        h.fx.published("0.11.0-1");
        h.fx.write("source.ipk", crate::pkgtest::ipk_bytes("0.11.0-1"));
        let manager = h.manager.clone();
        assert_eq!(blocking(move || manager.restore_owned()).await, Ok(true));
        let old_pid = h.fx.pids("fircd.pids")[0];
        let (started, _done, mut gate) = h.fx.hold_install();
        let pm = h.pm.clone();
        let mut op = tokio::task::spawn_blocking(move || pm.upgrade());
        assert_eq!(blocking(move || read_byte(started)).await, b'x');
        assert!(h.fx.pids("fircd.pids").len() == 1);
        let terms = fs::read_to_string(h.fx.d.join("fircd.terms")).unwrap_or_default();
        assert!(terms.contains(&old_pid.to_string()), "{terms}");
        assert!(!h.manager.running(), "старый fircd остановлен до opkg");
        assert_eq!(h.fx.root_read("opt/lib/opkg/info/firc.control"), "Package: firc\nVersion: 0.10.0-1\n");
        assert_eq!(h.lock.status(), OpStatus { busy: true, action: Some(Action::Upgrade), error: None });
        assert!(h.lock.begin(Action::Enable).is_none());
        assert_eq!(h.pm.start_uninstall().unwrap_err().code, "firc.busy");
        enter_gate(&mut gate);
        assert_eq!((&mut op).await.unwrap(), Ok(()));
        assert_eq!(h.fx.root_read("opt/lib/opkg/info/firc.control"), "Package: firc\nVersion: 0.11.0-1\n");
        assert!(h.manager.running());
        assert_eq!(h.lock.status(), OpStatus::default());
        assert_eq!(h.fx.pids("standalone.pids").len(), 0);
        assert!(fs::read_to_string(h.fx.d.join("s99.events")).unwrap_or_default().contains("disabled"));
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
        assert_eq!(h.fx.root_read("opt/lib/opkg/info/firc.control"), "Package: firc\nVersion: 0.10.0-1\n");
        assert_eq!(h.fx.root_read("opt/etc/firc/firc.conf"), conf);
        assert_eq!(h.fx.root_read("opt/etc/firc/groups.yaml"), groups);
        assert_eq!(h.fx.root_read("opt/etc/firc/tunnels.yaml"), tunnels);
        assert!(h.fx.opkg_calls().is_empty());
        assert!(h.fx.s99_calls().iter().any(|c| c == "args:start"));
        assert!(!h.fx.fircd_calls().iter().any(|c| c.contains("--purge")));
        assert!(!h.fx.fircd_calls().iter().any(|c| c.contains("--release")));
        // Отдельный демон S99 запустился и будет убран Drop стенда.
        assert!(!h.fx.pids("standalone.pids").is_empty());
    }

    // B32/B33: обновление при владельце-пользователе отклоняется до команд.
    #[tokio::test]
    async fn b32_upgrade_refused_owner_user_without_commands() {
        let h = H::new("upg-user", Some("firc"), Some("0.10.0-1"), Owner::User).await;
        h.fx.published("0.11.0-1");
        let pm = h.pm.clone();
        let error = blocking(move || pm.upgrade()).await.unwrap_err();
        assert_eq!((error.status, error.code.as_str()), (409, "firc.owner_user"));
        assert!(h.fx.opkg_calls().is_empty());
        assert!(h.fx.fetch_calls().is_empty());
        assert_eq!(h.fx.root_read("opt/lib/opkg/info/firc.control"), "Package: firc\nVersion: 0.10.0-1\n");
        assert!(!h.fx.has_mark());
        assert!(h.lock.status().error.as_deref().unwrap().contains("FIRC не передан"));
    }

    // B31: opkg поставил не ту версию — ошибка проверки, процесс остановлен,
    // метка и владелец AWGM сохранены.
    #[tokio::test]
    async fn b31_wrong_installed_version_is_error_and_stays_stopped() {
        let h = H::new("upg-wrong", Some("firc"), Some("0.10.0-1"), Owner::Awgm).await;
        h.fx.published("0.11.0-1");
        h.fx.write("source.ipk", crate::pkgtest::ipk_bytes("0.11.0-1"));
        h.fx.write("opkg.install-version", "0.10.5-1");
        let manager = h.manager.clone();
        assert_eq!(blocking(move || manager.restore_owned()).await, Ok(true));
        let pm = h.pm.clone();
        let error = blocking(move || pm.upgrade()).await.unwrap_err();
        assert!(error.message.contains("ожидалась 0.11.0-1"), "{error:?}");
        assert!(error.message.contains("0.10.5-1"), "{error:?}");
        assert_eq!(h.fx.root_read("opt/lib/opkg/info/firc.control"), "Package: firc\nVersion: 0.10.5-1\n");
        assert!(!h.manager.running());
        assert!(h.fx.has_mark());
        assert_eq!(h.manager.owner(), Owner::Awgm);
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
        assert!(!h.fx.root.join("opt/lib/opkg/info/firc.control").exists());
        assert!(!h.fx.has_mark());
        assert_eq!(h.manager.owner(), Owner::User);
        assert_eq!(h.fx.root_read("opt/etc/firc/firc.conf"), conf);
        assert!(h.lock.status().error.as_deref().unwrap().contains("remove gone but failed"));
    }

}
