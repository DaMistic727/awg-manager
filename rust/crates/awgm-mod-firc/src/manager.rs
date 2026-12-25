//! Оркестрация жизненного цикла FIRC (B5–B13, B25, B28, B32, B33, B35–B39).
//!
//! Менеджер владеет дочерним `fircd` явно (через [`FircdProcess`] и
//! [`ProcessControl`]), держит единственного владельца в файле данных
//! `awgm-store`, приводит систему к желаемому состоянию на старте и выполняет
//! изменяющие операции под уже взятым [`OpLock`] (B33). Методы синхронны и
//! блокирующие: модуль зовёт их из `spawn_blocking`, а пакетный слой D3 — из
//! своей фоновой задачи под тем же `OwnedOpGuard`. Свой `OpLock` менеджер не
//! берёт.
//!
//! Никаких периодических опросов, TTL-кэшей и таймерных повторов здесь нет:
//! состояние пакета читается в момент решения (B12), готовность процесса
//! ждётся через readiness-FD с одним сроком (B35), завершение — по событию от
//! reaper-потока с ограниченным сроком на SIGTERM и SIGKILL.

use std::convert::Infallible;
use std::fmt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use awgm_proto::core::{Core, CoreError};
use awgm_proto::events::Publish;
use awgm_proto::exclusive::ExclusiveState;
use awgm_store::{Changed, StoreHandle, UpdateError};
use serde::Serialize;
use serde_json::{Value, json};
use tokio::runtime::Handle;
use tokio::sync::mpsc;

use crate::data::{Data, Owner};
use crate::log;
use crate::oplock::{OpLock, OpStatus};
use crate::package::{self, MINIMUM_VERSION, PackageInfo, PackageStateError};
use crate::process::{
    ExitInfo, ExitWatcher, FircdProcess, LaunchRefused, LaunchSpec, ProcessControl,
    ReadyCancel, SpawnError, TerminateError,
};
use crate::system::{
    self, MIN_STOP_STANDALONE_TIMEOUT, InitError, ReleaseError, ReleaseOutcome, StartOutcome,
    StopOutcome,
};

/// Ключ инвалидации статуса интеграции; тот же — в `resources` манифеста.
pub const RESOURCE_STATUS: &str = "firc.status";

const MODULE_NAME: &str = "firc";
const CONFIG_PATH: &str = "opt/etc/firc/firc.conf";
const DISABLED_PATH: &str = "opt/etc/firc/disabled";

/// Сколько ждать готовности `fircd` по readiness-FD (B35).
const READY_TIMEOUT: Duration = Duration::from_secs(30);
/// Срок `fircd --release` до принудительного снятия (B25).
const RELEASE_TIMEOUT: Duration = Duration::from_secs(60);
/// Сколько ждать штатного завершения `fircd` после SIGTERM.
const STOP_GRACE: Duration = Duration::from_secs(3);
/// Сколько ждать после SIGKILL, прежде чем вернуть ошибку, сохранив владение.
const KILL_GRACE: Duration = Duration::from_secs(1);
/// Срок `S99firc stop` — не меньше 75 с (B36, system.rs).
const STANDALONE_TIMEOUT: Duration = MIN_STOP_STANDALONE_TIMEOUT;

/// Тайминги менеджера; в тестах уменьшаются, в выпуске — константы выше.
#[derive(Debug, Clone)]
pub(crate) struct Timings {
    pub(crate) ready: Duration,
    pub(crate) release: Duration,
    pub(crate) stop_standalone: Duration,
    pub(crate) start_standalone: Duration,
    pub(crate) stop_grace: Duration,
    pub(crate) kill_grace: Duration,
}

impl Default for Timings {
    fn default() -> Self {
        Self {
            ready: READY_TIMEOUT,
            release: RELEASE_TIMEOUT,
            stop_standalone: STANDALONE_TIMEOUT,
            start_standalone: STANDALONE_TIMEOUT,
            stop_grace: STOP_GRACE,
            kill_grace: KILL_GRACE,
        }
    }
}

/// Отказ операции модуля в форме контракта (`MODULES.md` §0).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    pub status: u16,
    pub code: String,
    pub message: String,
    pub details: Option<Value>,
}

impl Failure {
    pub fn new(status: u16, code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            status,
            code: code.into(),
            message: message.into(),
            details: None,
        }
    }

    pub fn with_details(mut self, details: Value) -> Self {
        self.details = Some(details);
        self
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(500, "internal", message)
    }

    pub fn busy() -> Self {
        Self::new(409, "firc.busy", "идёт другая операция FIRC")
    }

    pub fn unavailable(message: impl Into<String>) -> Self {
        Self::new(503, "unavailable", message)
    }

    pub fn owner_user(action: &str) -> Self {
        Self::new(
            409,
            "firc.owner_user",
            format!("FIRC не передан под управление AWGM: действие {action} недоступно"),
        )
    }

    pub fn not_ready(info: &PackageInfo) -> Self {
        let message = match info {
            PackageInfo::Absent => "пакет firc не установлен".to_owned(),
            PackageInfo::Unsupported(reason) => format!("пакет firc не поддерживается: {reason}"),
            PackageInfo::Ready { version } => format!("пакет firc {version} не готов"),
        };
        Self::new(409, "firc.not_ready", message)
    }

    pub fn from_core(error: CoreError) -> Self {
        match error {
            CoreError::Api { status, body } => Self {
                status,
                code: body.code,
                message: body.message,
                details: body.details,
            },
            CoreError::Transport(message) => Self::new(
                503,
                "unavailable",
                format!("ядро недоступно: {message}"),
            ),
        }
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Failure {}

/// Фаза принадлежащего модулю процесса `fircd`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Phase {
    Stopped,
    Starting,
    Running,
    Stopping,
    Failed,
}

/// Наблюдаемое состояние интеграции без блокировки на операции (B33).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    pub owner: Owner,
    pub phase: Phase,
    pub last_error: Option<String>,
}

impl Snapshot {
    /// Запущен ли принадлежащий модулю `fircd` (и сообщил готовность).
    pub fn running(&self) -> bool {
        self.phase == Phase::Running
    }
}

struct State {
    snapshot: Snapshot,
    process: Option<ManagedProcess>,
    next_run: u64,
}

struct ManagedProcess {
    run: u64,
    pid: u32,
    control: ProcessControl,
    signal: Arc<ExitSignal>,
    stop_requested: bool,
}

#[derive(Debug, Clone)]
enum ExitResult {
    Exited(ExitInfo),
    WaitFailed(String),
}

#[derive(Debug)]
struct ExitSignal {
    exit: Mutex<Option<ExitResult>>,
    cv: Condvar,
}

impl ExitSignal {
    fn new() -> Self {
        Self {
            exit: Mutex::new(None),
            cv: Condvar::new(),
        }
    }

    fn set(&self, result: ExitResult) {
        *self.exit.lock().unwrap_or_else(PoisonError::into_inner) = Some(result);
        self.cv.notify_all();
    }

    fn wait_until(&self, deadline: Instant) -> Option<ExitResult> {
        let mut guard = self.exit.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            if let Some(result) = guard.clone() {
                return Some(result);
            }
            let now = Instant::now();
            if now >= deadline {
                return None;
            }
            let (next, _) = self
                .cv
                .wait_timeout(guard, deadline.saturating_duration_since(now))
                .unwrap_or_else(PoisonError::into_inner);
            guard = next;
        }
    }
}

struct Active {
    count: usize,
    stopping: bool,
}

struct Inner {
    state: Mutex<State>,
    active: Mutex<Active>,
    active_cv: Condvar,
    armed: AtomicBool,
}

struct ActiveGuard<'a> {
    inner: &'a Inner,
}

impl Drop for ActiveGuard<'_> {
    fn drop(&mut self) {
        let mut active = self.inner.active.lock().unwrap_or_else(PoisonError::into_inner);
        active.count = active.count.saturating_sub(1);
        if active.count == 0 {
            self.inner.active_cv.notify_all();
        }
    }
}

/// Владелец жизненного цикла FIRC. Клонируется как разделяемая ручка.
#[derive(Clone)]
pub struct Manager {
    root: PathBuf,
    run_dir: PathBuf,
    store: StoreHandle<Data>,
    core: Core,
    lock: Arc<OpLock>,
    rt: Handle,
    cancel: ReadyCancel,
    inner: Arc<Inner>,
    crash_tx: mpsc::UnboundedSender<ExitInfo>,
    timings: Timings,
}

impl Manager {
    /// Создаёт менеджер и канал аварийного выхода принадлежащего `fircd` (B11).
    ///
    /// Канал получает `ExitInfo`, когда принадлежащий модулю `fircd` падает
    /// после готовности модуля (сигнал или ненулевой код). Обычная остановка
    /// извне (код 0) и остановки по просьбе модуля событие не дают (B37).
    pub fn new(
        root: PathBuf,
        run_dir: PathBuf,
        store: StoreHandle<Data>,
        core: Core,
        lock: Arc<OpLock>,
        rt: Handle,
    ) -> Result<(Manager, mpsc::UnboundedReceiver<ExitInfo>), String> {
        Self::with_timings(root, run_dir, store, core, lock, rt, Timings::default())
    }

    pub(crate) fn with_timings(
        root: PathBuf,
        run_dir: PathBuf,
        store: StoreHandle<Data>,
        core: Core,
        lock: Arc<OpLock>,
        rt: Handle,
        timings: Timings,
    ) -> Result<(Manager, mpsc::UnboundedReceiver<ExitInfo>), String> {
        let cancel = ReadyCancel::new().map_err(|e| format!("pipe отмены: {e}"))?;
        let (crash_tx, crash_rx) = mpsc::unbounded_channel();
        let snapshot = Snapshot {
            owner: store.get().owner,
            phase: Phase::Stopped,
            last_error: None,
        };
        let inner = Arc::new(Inner {
            state: Mutex::new(State {
                snapshot,
                process: None,
                next_run: 0,
            }),
            active: Mutex::new(Active {
                count: 0,
                stopping: false,
            }),
            active_cv: Condvar::new(),
            armed: AtomicBool::new(false),
        });
        Ok((
            Manager {
                root,
                run_dir,
                store,
                core,
                lock,
                rt,
                cancel,
                inner,
                crash_tx,
                timings,
            },
            crash_rx,
        ))
    }

    /// Общий замок изменяющих операций (B33).
    pub fn op_lock(&self) -> Arc<OpLock> {
        Arc::clone(&self.lock)
    }

    /// Снимок состояния интеграции для `GET /status`.
    pub fn snapshot(&self) -> Snapshot {
        self.lock_state().snapshot.clone()
    }

    pub fn owner(&self) -> Owner {
        self.lock_state().snapshot.owner
    }

    pub fn running(&self) -> bool {
        self.lock_state().snapshot.running()
    }

    /// После успешного `POST /ready` падение owned-процесса становится аварией
    /// B11 и будит ядро через [`Manager`] канал (один немедленный перезапуск).
    pub fn mark_ready(&self) {
        self.inner
            .armed
            .store(true, AtomicOrdering::Release);
    }

    /// Состояние операции под общим замком, без ожидания (B33).
    pub fn op_status(&self) -> OpStatus {
        self.lock.status()
    }

    /// Опубликовать инвалидацию `firc.status` (её же публикуют операции).
    pub fn publish_status(&self, reason: &str) {
        let event = Publish::Invalidate {
            resource: RESOURCE_STATUS.to_owned(),
            reason: reason.to_owned(),
        };
        if let Err(error) = self.rt.block_on(self.core.publish(&event)) {
            log::warn(format_args!("событие {RESOURCE_STATUS} не опубликовано: {error}"));
        }
    }

    /// Наличие метки `disabled` (B32).
    pub fn disabled_flag(&self) -> bool {
        system::disabled_present(&self.root)
    }

    /// Поставить метку `disabled`; ошибка — отказ операции.
    pub fn set_disabled_flag(&self) -> Result<(), Failure> {
        let _active = self.enter()?;
        system::set_disabled(&self.root)
            .map_err(|e| Failure::internal(format!("метка {}: {e}", self.disabled_path())))
    }

    /// Снять метку `disabled`; ошибка — отказ операции.
    pub fn clear_disabled_flag(&self) -> Result<(), Failure> {
        let _active = self.enter()?;
        system::remove_disabled(&self.root)
            .map_err(|e| Failure::internal(format!("метка {}: {e}", self.disabled_path())))
    }

    /// Записать владельца FIRC в файл данных (B13, B32).
    pub fn set_owner(&self, owner: Owner) -> Result<(), Failure> {
        let _active = self.enter()?;
        let before = self.owner();
        match self.write_owner(owner) {
            Ok(()) => {
                if before != owner {
                    self.publish_status("owner");
                }
                Ok(())
            }
            Err(error) => {
                self.record_and_publish("owner", &error);
                Err(error)
            }
        }
    }

    /// Право на группу `routing` сейчас у FIRC (`GET /exclusive`).
    pub fn right_held(&self) -> Result<bool, Failure> {
        let state = self.rt.block_on(self.core.exclusive()).map_err(Failure::from_core)?;
        Ok(holder_is_firc(&state))
    }

    /// Остановить принадлежащий AWGM дочерний `fircd`, не меняя владельца,
    /// метку и право группы. `true` — процесс был и остановлен.
    pub fn stop_owned(&self) -> Result<bool, Failure> {
        let _active = self.enter()?;
        match self.stop_owned_inner() {
            Ok(was_running) => {
                if was_running {
                    self.set_last_error(None);
                    self.publish_status("stop");
                }
                Ok(was_running)
            }
            Err(error) => {
                self.record_and_publish("stop", &error);
                Err(error)
            }
        }
    }

    /// Запустить принадлежащий AWGM `fircd`, если владелец AWGM, пакет готов,
    /// метка стоит и право группы у FIRC. Иначе `false` без изменений.
    /// Под уже взятым `OpLock` (B33). Используется пакетными операциями D3 и
    /// приведением старта.
    pub fn restore_owned(&self) -> Result<bool, Failure> {
        let _active = self.enter()?;
        let result = self.restore_owned_inner();
        match result {
            Ok(started) => {
                if started {
                    self.set_last_error(None);
                    self.publish_status("start");
                }
                Ok(started)
            }
            Err(error) => {
                self.record_and_publish("start", &error);
                Err(error)
            }
        }
    }

    /// Синоним [`Self::restore_owned`] для пакетного слоя D3.
    pub fn start_owned(&self) -> Result<bool, Failure> {
        self.restore_owned()
    }

    fn restore_owned_inner(&self) -> Result<bool, Failure> {
        if self.owner() != Owner::Awgm {
            return Ok(false);
        }
        let info = self.detect_package()?;
        if !matches!(info, PackageInfo::Ready { .. }) {
            return Ok(false);
        }
        self.ensure_flag()?;
        let state = self.rt.block_on(self.core.exclusive()).map_err(Failure::from_core)?;
        if !holder_is_firc(&state) {
            return Ok(false);
        }
        if self.lock_state().process.is_some() {
            if self.running() {
                return Ok(true);
            }
            return Err(Failure::new(
                409,
                "firc.launch_failed",
                "предыдущий fircd ещё не перехвачен",
            ));
        }
        let launch = self.launch_spec(&info)?;
        self.start_process(launch)?;
        Ok(true)
    }

    /// Идемпотентное приведение системы к желаемому состоянию на старте
    /// (MODULES.md §4, B32, B37).
    pub fn converge_on_start(&self) -> Result<(), Failure> {
        let _active = self.enter()?;
        let result = self.converge_inner();
        match &result {
            Ok(()) => {}
            Err(error) => {
                self.set_last_error(Some(error.message.clone()));
                log::error(format_args!("приведение FIRC: {}", error.message));
            }
        }
        result
    }

    fn converge_inner(&self) -> Result<(), Failure> {
        if self.owner() != Owner::Awgm {
            return Ok(());
        }
        self.ensure_flag()?;
        let info = self.detect_package()?;
        if !matches!(info, PackageInfo::Ready { .. }) {
            return Ok(());
        }
        let launch = self.launch_spec(&info)?;
        let state = self.rt.block_on(self.core.exclusive()).map_err(Failure::from_core)?;
        if !holder_is_firc(&state) {
            return Ok(());
        }
        if self.lock_state().process.is_some() {
            if self.running() {
                return Ok(());
            }
            return Err(Failure::new(
                409,
                "firc.launch_failed",
                "предыдущий fircd ещё не перехвачен",
            ));
        }
        self.start_process(launch)
    }

    /// Передать FIRC под управление AWGM (B32).
    pub fn adopt(&self) -> Result<(), Failure> {
        let _active = self.enter()?;
        let result = self.adopt_inner();
        match &result {
            Ok(()) => {
                self.set_last_error(None);
                self.publish_status("adopt");
            }
            Err(error) => self.record_and_publish("adopt", error),
        }
        result
    }

    fn adopt_inner(&self) -> Result<(), Failure> {
        if self.owner() == Owner::Awgm {
            // Повтор передачи не запускает второй экземпляр: метка остаётся,
            // состояние процесса не трогается.
            self.ensure_flag()?;
            return Ok(());
        }
        let info = self.detect_package()?;
        if !matches!(info, PackageInfo::Ready { .. }) {
            return Err(Failure::not_ready(&info));
        }
        let launch = self.launch_spec(&info)?;

        let exclusive = self.rt.block_on(self.core.exclusive()).map_err(Failure::from_core)?;
        let was_held = holder_is_firc(&exclusive);
        let mut took_right = false;
        if !was_held {
            if let Some(holder) = &exclusive.holder {
                return Err(Failure::new(
                    409,
                    "conflict",
                    format!("включён модуль {holder}"),
                )
                .with_details(json!({ "holder": holder.to_string() })));
            }
            self.rt
                .block_on(self.core.exclusive_take())
                .map_err(Failure::from_core)?;
            took_right = true;
        }

        let had_flag = system::disabled_present(&self.root);
        let mut flag_changed = false;
        if !had_flag {
            if let Err(error) = system::set_disabled(&self.root) {
                let mut errors = vec![format!("метка {}: {error}", self.disabled_path())];
                if took_right && let Err(right) = self.free_right() {
                    errors.push(right.message);
                }
                return Err(Failure::internal(errors.join("; ")));
            }
            flag_changed = true;
        }

        if let Err(error) = self.stop_standalone() {
            let mut errors = vec![error.message.clone()];
            if flag_changed {
                self.restore_flag(false, &mut errors);
            }
            if took_right && let Err(right) = self.free_right() {
                errors.push(right.message);
            }
            return Err(with_message(error, errors.join("; ")));
        }

        if let Err(error) = self.start_process(launch) {
            let mut errors = vec![error.message.clone()];
            if flag_changed {
                self.restore_flag(false, &mut errors);
            }
            if took_right && let Err(right) = self.free_right() {
                errors.push(right.message);
            }
            if let Err(start) = self.start_standalone() {
                errors.push(format!("вернуть отдельную службу: {}", start.message));
            }
            return Err(with_message(error, errors.join("; ")));
        }

        if let Err(error) = self.write_owner(Owner::Awgm) {
            let mut errors = vec![error.message.clone()];
            if let Err(stop) = self.stop_owned_inner() {
                errors.push(stop.message);
            }
            if !self.has_process() {
                if flag_changed {
                    self.restore_flag(false, &mut errors);
                }
                if took_right && let Err(right) = self.free_right() {
                    errors.push(right.message);
                }
                if let Err(start) = self.start_standalone() {
                    errors.push(format!("вернуть отдельную службу: {}", start.message));
                }
            }
            return Err(Failure::new(error.status, error.code, errors.join("; ")));
        }
        Ok(())
    }

    /// Вернуть FIRC пользователю (B36): остановить дочерний `fircd`, снять
    /// метку, записать владельца и запустить `S99firc start`.
    pub fn return_to_user(&self) -> Result<(), Failure> {
        let _active = self.enter()?;
        let result = self.return_inner();
        match &result {
            Ok(()) => {
                self.set_last_error(None);
                self.publish_status("return");
            }
            Err(error) => self.record_and_publish("return", error),
        }
        result
    }

    fn return_inner(&self) -> Result<(), Failure> {
        if self.owner() != Owner::Awgm {
            return Err(Failure::new(
                409,
                "firc.owner_user",
                "FIRC уже принадлежит пользователю",
            ));
        }
        let exclusive = self.rt.block_on(self.core.exclusive()).map_err(Failure::from_core)?;
        let right_held = holder_is_firc(&exclusive);

        let was_running = self.stop_owned_inner()?;

        if (was_running || right_held) && let Err(error) = self.run_release() {
            let mut errors = vec![error.message.clone()];
            self.restore_running(was_running, &mut errors);
            return Err(with_message(error, errors.join("; ")));
        }

        if let Err(error) = system::remove_disabled(&self.root) {
            let mut errors = vec![format!("снять метку {}: {error}", self.disabled_path())];
            self.restore_flag(true, &mut errors);
            self.restore_running(was_running, &mut errors);
            return Err(Failure::internal(errors.join("; ")));
        }

        if right_held && let Err(error) = self.free_right() {
            let mut errors = vec![error.message.clone()];
            self.restore_flag(true, &mut errors);
            self.restore_running(was_running, &mut errors);
            return Err(Failure::new(error.status, error.code, errors.join("; ")));
        }

        if let Err(error) = self.write_owner(Owner::User) {
            let mut errors = vec![error.message.clone()];
            self.restore_flag(true, &mut errors);
            if right_held && let Err(right) = self.take_right() {
                errors.push(format!("вернуть право группы: {}", right.message));
            }
            self.restore_running(was_running, &mut errors);
            return Err(Failure::new(error.status, error.code, errors.join("; ")));
        }

        // Владелец уже пользователь: отказ S99firc оставляет его пользователем
        // и не поднимает принадлежащий модулю процесс (B36).
        self.start_standalone()
    }

    /// Включить FIRC: взять право группы и запустить принадлежащий `fircd` (B7, B10).
    pub fn enable(&self) -> Result<(), Failure> {
        let _active = self.enter()?;
        let result = self.enable_inner();
        match &result {
            Ok(()) => {
                self.set_last_error(None);
                self.publish_status("enable");
            }
            Err(error) => self.record_and_publish("enable", error),
        }
        result
    }

    fn enable_inner(&self) -> Result<(), Failure> {
        if self.owner() != Owner::Awgm {
            return Err(Failure::owner_user("включение"));
        }
        let info = self.detect_package()?;
        if !matches!(info, PackageInfo::Ready { .. }) {
            return Err(Failure::not_ready(&info));
        }
        let launch = self.launch_spec(&info)?;

        let exclusive = self.rt.block_on(self.core.exclusive()).map_err(Failure::from_core)?;
        let was_held = holder_is_firc(&exclusive);
        let mut took_right = false;
        if !was_held {
            if let Some(holder) = exclusive.holder {
                return Err(Failure::new(
                    409,
                    "conflict",
                    format!("включён модуль {holder}"),
                )
                .with_details(json!({ "holder": holder.to_string() })));
            }
            self.rt
                .block_on(self.core.exclusive_take())
                .map_err(Failure::from_core)?;
            took_right = true;
        }
        if let Err(error) = self.ensure_flag() {
            let mut failure = error;
            if took_right {
                match self.run_release() {
                    Ok(()) => {
                        if let Err(right) = self.free_right() {
                            failure.message = format!("{}; {}", failure.message, right.message);
                        }
                    }
                    Err(release) => {
                        failure.message = format!(
                            "{}; высвобождение трафика перед отказом: {}",
                            failure.message, release.message
                        );
                    }
                }
            }
            return Err(failure);
        }

        if self.lock_state().process.is_some() {
            if self.running() {
                return Ok(());
            }
            let mut error = Failure::new(
                409,
                "firc.launch_failed",
                "предыдущий fircd ещё не перехвачен",
            );
            if took_right && let Err(right) = self.free_right() {
                error.message = format!("{}; {}", error.message, right.message);
            }
            return Err(error);
        }

        if let Err(error) = self.start_process(launch) {
            let mut errors = vec![error.message.clone()];
            if took_right && !self.has_process() {
                match self.run_release() {
                    Ok(()) => {
                        if let Err(right) = self.free_right() {
                            errors.push(right.message);
                        }
                    }
                    Err(release) => {
                        errors.push(format!(
                            "высвобождение трафика перед отказом: {}",
                            release.message
                        ));
                    }
                }
            }
            return Err(with_message(error, errors.join("; ")));
        }
        Ok(())
    }

    /// Выключить FIRC: остановить дочерний процесс, подтвердить `--release`
    /// и освободить право группы (B8, B25).
    pub fn disable(&self) -> Result<(), Failure> {
        let _active = self.enter()?;
        let result = self.disable_inner();
        match &result {
            Ok(()) => {
                self.set_last_error(None);
                self.publish_status("disable");
            }
            Err(error) => self.record_and_publish("disable", error),
        }
        result
    }

    fn disable_inner(&self) -> Result<(), Failure> {
        if self.owner() != Owner::Awgm {
            return Err(Failure::owner_user("выключение"));
        }
        let exclusive = self.rt.block_on(self.core.exclusive()).map_err(Failure::from_core)?;
        let right_held = holder_is_firc(&exclusive);
        self.ensure_flag()?;
        let was_running = self.stop_owned_inner()?;

        if (was_running || right_held) && let Err(error) = self.run_release() {
            let mut errors = vec![error.message.clone()];
            self.restore_running(was_running, &mut errors);
            return Err(with_message(error, errors.join("; ")));
        }
        if right_held && let Err(error) = self.free_right() {
            let mut errors = vec![error.message.clone()];
            self.restore_running(was_running, &mut errors);
            return Err(Failure::new(error.status, error.code, errors.join("; ")));
        }
        Ok(())
    }

    /// Перезапустить принадлежащий `fircd`, не меняя выбор движка (B10).
    pub fn restart(&self) -> Result<(), Failure> {
        let _active = self.enter()?;
        let result = self.restart_inner();
        match &result {
            Ok(()) => {
                self.set_last_error(None);
                self.publish_status("restart");
            }
            Err(error) => self.record_and_publish("restart", error),
        }
        result
    }

    fn restart_inner(&self) -> Result<(), Failure> {
        if self.owner() != Owner::Awgm {
            return Err(Failure::owner_user("перезапуск"));
        }
        let info = self.detect_package()?;
        if !matches!(info, PackageInfo::Ready { .. }) {
            return Err(Failure::not_ready(&info));
        }
        let launch = self.launch_spec(&info)?;
        let exclusive = self.rt.block_on(self.core.exclusive()).map_err(Failure::from_core)?;
        if !holder_is_firc(&exclusive) {
            return Err(Failure::new(
                409,
                "firc.not_enabled",
                "FIRC не выбран движком маршрутизации (право группы не у FIRC)",
            ));
        }
        self.ensure_flag()?;
        self.stop_owned_inner()?;
        self.start_process(launch)?;
        Ok(())
    }

    /// Остановка модуля: отменить ожидания, дождаться операций и остановить
    /// принадлежащий `fircd` с ограниченным завершением (B6).
    pub fn shutdown(&self) {
        {
            let mut active = self.inner.active.lock().unwrap_or_else(PoisonError::into_inner);
            active.stopping = true;
            let mut guard = active;
            self.cancel.cancel();
            while guard.count > 0 {
                guard = self
                    .inner
                    .active_cv
                    .wait(guard)
                    .unwrap_or_else(PoisonError::into_inner);
            }
        }
        if let Err(error) = self.stop_owned_inner() {
            log::error(format_args!("остановка fircd: {}", error.message));
        }
    }

    fn enter(&self) -> Result<ActiveGuard<'_>, Failure> {
        let mut active = self.inner.active.lock().unwrap_or_else(PoisonError::into_inner);
        if active.stopping {
            return Err(Failure::unavailable("модуль останавливается"));
        }
        active.count += 1;
        Ok(ActiveGuard { inner: &self.inner })
    }

    fn lock_state(&self) -> MutexGuard<'_, State> {
        self.inner.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn has_process(&self) -> bool {
        self.lock_state().process.is_some()
    }

    fn disabled_path(&self) -> String {
        self.root.join(DISABLED_PATH).display().to_string()
    }

    fn ensure_flag(&self) -> Result<(), Failure> {
        if system::disabled_present(&self.root) {
            return Ok(());
        }
        system::set_disabled(&self.root)
            .map_err(|e| Failure::internal(format!("метка {}: {e}", self.disabled_path())))
    }

    fn restore_flag(&self, previous: bool, errors: &mut Vec<String>) {
        let result = if previous {
            system::set_disabled(&self.root)
        } else {
            system::remove_disabled(&self.root)
        };
        if let Err(error) = result {
            errors.push(format!("вернуть метку {}: {error}", self.disabled_path()));
        }
    }

    fn detect_package(&self) -> Result<PackageInfo, Failure> {
        package::detect(&self.root, MINIMUM_VERSION)
            .map_err(|error: PackageStateError| Failure::internal(error.to_string()))
    }

    fn launch_spec(&self, info: &PackageInfo) -> Result<LaunchSpec, Failure> {
        let launch = LaunchSpec::authorize(
            package::binary_path(&self.root),
            self.root.join(CONFIG_PATH),
            info,
        )
        .map_err(|refused: LaunchRefused| match refused {
            LaunchRefused::NotReady(info) => Failure::not_ready(&info),
            LaunchRefused::VersionBelowMinimum { version, minimum } => Failure::new(
                409,
                "firc.not_ready",
                format!("версия firc {version} ниже минимальной {minimum}"),
            ),
        })?;
        let executable = launch.executable();
        match executable.try_exists() {
            Ok(true) => Ok(launch),
            Ok(false) => Err(Failure::new(
                502,
                "firc.launch_failed",
                format!(
                    "бинарь {} отсутствует — переустановите пакет FIRC",
                    executable.display()
                ),
            )),
            Err(error) => Err(Failure::internal(format!(
                "{}: {error}",
                executable.display()
            ))),
        }
    }

    fn write_owner(&self, owner: Owner) -> Result<(), Failure> {
        let result = self.rt.block_on(self.store.update(move |data| {
            data.owner = owner;
            Ok::<(), Infallible>(())
        }));
        match result {
            Ok(Changed::Written | Changed::Unchanged) => {
                self.lock_state().snapshot.owner = owner;
                Ok(())
            }
            Err(UpdateError::Rejected(never)) => match never {},
            Err(UpdateError::Io(error)) => Err(Failure::internal(error.to_string())),
            Err(UpdateError::Closed) => Err(Failure::internal("хранилище модуля закрыто")),
        }
    }

    fn set_last_error(&self, error: Option<String>) {
        self.lock_state().snapshot.last_error = error;
    }

    fn record_and_publish(&self, reason: &str, failure: &Failure) {
        log::error(format_args!("{reason}: {}", failure.message));
        self.set_last_error(Some(failure.message.clone()));
        self.publish_status(reason);
    }

    fn free_right(&self) -> Result<(), Failure> {
        self.rt
            .block_on(self.core.exclusive_free())
            .map_err(Failure::from_core)
    }

    fn take_right(&self) -> Result<(), Failure> {
        self.rt
            .block_on(self.core.exclusive_take())
            .map_err(Failure::from_core)
    }

    fn run_release(&self) -> Result<(), Failure> {
        match system::run_release(
            &self.root,
            &self.run_dir,
            self.timings.release,
            &self.cancel,
        ) {
            Ok(ReleaseOutcome::Released) => Ok(()),
            Ok(outcome) => Err(release_failure(outcome)),
            Err(error) => Err(release_error_failure(error)),
        }
    }

    fn stop_standalone(&self) -> Result<(), Failure> {
        match system::stop_standalone(
            &self.root,
            &self.run_dir,
            self.timings.stop_standalone,
            &self.cancel,
        ) {
            Ok(StopOutcome::Ok) => Ok(()),
            Ok(StopOutcome::Failed { exit, reason }) => Err(Failure::new(
                502,
                "firc.standalone_failed",
                with_reason(&format!("S99firc stop завершился ({exit})"), &reason),
            )),
            Ok(StopOutcome::Timeout { reason }) => Err(Failure::new(
                502,
                "firc.standalone_failed",
                format!("S99firc stop: {reason}"),
            )),
            Ok(StopOutcome::Cancelled) => {
                Err(Failure::unavailable("S99firc stop отменён остановкой модуля"))
            }
            Err(error) => Err(init_failure(error)),
        }
    }

    fn start_standalone(&self) -> Result<(), Failure> {
        match system::start_standalone(
            &self.root,
            &self.run_dir,
            self.timings.start_standalone,
            &self.cancel,
        ) {
            Ok(StartOutcome::Ok) => Ok(()),
            Ok(StartOutcome::Failed { exit, reason }) => Err(Failure::new(
                502,
                "firc.standalone_failed",
                with_reason(&format!("S99firc start завершился ({exit})"), &reason),
            )),
            Ok(StartOutcome::StillStarting) => Err(Failure::new(
                502,
                "firc.standalone_failed",
                "S99firc start не завершился до срока; служба продолжает запуск",
            )),
            Ok(StartOutcome::Cancelled) => {
                Err(Failure::unavailable("S99firc start отменён остановкой модуля"))
            }
            Err(error) => Err(init_failure(error)),
        }
    }

    fn restore_running(&self, was_running: bool, errors: &mut Vec<String>) {
        if !was_running || self.has_process() {
            return;
        }
        match self.right_held() {
            Ok(true) => match self.detect_package().and_then(|info| self.launch_spec(&info)) {
                Ok(launch) => {
                    if let Err(error) = self.start_process(launch) {
                        errors.push(format!("восстановить fircd: {}", error.message));
                    }
                }
                Err(error) => errors.push(format!("восстановить fircd: {}", error.message)),
            },
            Ok(false) => errors.push(
                "fircd не восстановлен: право группы routing не у FIRC".to_owned(),
            ),
            Err(error) => errors.push(format!("fircd не восстановлен: {}", error.message)),
        }
    }

    fn start_process(&self, launch: LaunchSpec) -> Result<(), Failure> {
        if self.cancel.is_cancelled() {
            return Err(Failure::unavailable("модуль останавливается"));
        }
        if self.has_process() {
            return Err(Failure::new(
                409,
                "firc.launch_failed",
                "fircd уже запущен или не перехвачен",
            ));
        }
        self.ensure_flag()?;
        self.lock_state().snapshot.phase = Phase::Starting;
        let process = match FircdProcess::spawn(launch) {
            Ok(process) => process,
            Err(error) => {
                self.lock_state().snapshot.phase = Phase::Stopped;
                return Err(spawn_failure(error));
            }
        };
        let deadline = Instant::now() + self.timings.ready;
        match process.wait_ready(deadline, &self.cancel) {
            Ok(process) => self.install_ready_process(process),
            Err(error) => {
                let mut message = format!("fircd не готов: {}", error.error);
                if let Some(process) = error.process
                    && let Err(stop) = self.track_stopping(process)
                {
                    message.push_str("; ");
                    message.push_str(&stop.message);
                }
                if !self.has_process() {
                    self.lock_state().snapshot.phase = Phase::Stopped;
                }
                Err(Failure::new(502, "firc.launch_failed", message))
            }
        }
    }

    fn install_ready_process(&self, process: FircdProcess) -> Result<(), Failure> {
        self.install_tracked(process, false, Phase::Running)
    }

    fn track_stopping(&self, process: FircdProcess) -> Result<(), Failure> {
        self.install_tracked(process, true, Phase::Stopping)?;
        self.stop_owned_inner().map(drop)
    }

    fn install_tracked(
        &self,
        process: FircdProcess,
        stop_requested: bool,
        phase: Phase,
    ) -> Result<(), Failure> {
        let pid = process.id();
        log::info(format_args!("fircd запущен (pid {pid})"));
        let (control, watcher) = process.into_tracked();
        let signal = Arc::new(ExitSignal::new());
        let run = {
            let mut state = self.lock_state();
            state.next_run += 1;
            let run = state.next_run;
            state.process = Some(ManagedProcess {
                run,
                pid,
                control: control.clone(),
                signal: Arc::clone(&signal),
                stop_requested,
            });
            state.snapshot.phase = phase;
            run
        };
        let manager = self.clone();
        let reap_signal = Arc::clone(&signal);
        match thread::Builder::new()
            .name("fircd-reap".to_owned())
            .spawn(move || manager.reap_process(run, reap_signal, watcher))
        {
            Ok(_) => Ok(()),
            Err(error) => {
                let _ = control.kill();
                {
                    let mut state = self.lock_state();
                    if state.process.as_ref().is_some_and(|p| p.run == run) {
                        state.process.take();
                    }
                    state.snapshot.phase = Phase::Failed;
                }
                signal.set(ExitResult::WaitFailed(error.to_string()));
                Err(Failure::new(
                    502,
                    "firc.launch_failed",
                    format!("поток перехвата fircd ({pid}): {error}"),
                ))
            }
        }
    }

    fn reap_process(&self, run: u64, signal: Arc<ExitSignal>, watcher: ExitWatcher) {
        let result = match watcher.wait() {
            Ok(status) => ExitResult::Exited(ExitInfo::from_status(status)),
            Err(error) => ExitResult::WaitFailed(error.to_string()),
        };
        let mut action: Option<ExitAction> = None;
        {
            let mut state = self.lock_state();
            if state.process.as_ref().is_some_and(|p| p.run == run) {
                let process = state.process.take().expect("проверено выше");
                if process.stop_requested {
                    state.snapshot.phase = Phase::Stopped;
                } else {
                    let normal = matches!(
                        &result,
                        ExitResult::Exited(info)
                            if info.code == Some(0) && info.signal.is_none()
                    );
                    if normal {
                        state.snapshot.phase = Phase::Stopped;
                        state.snapshot.last_error = None;
                        action = Some(ExitAction::NormalExit);
                    } else {
                        state.snapshot.phase = Phase::Failed;
                        let text = exit_text(&result);
                        state.snapshot.last_error = Some(text.clone());
                        action = Some(ExitAction::Crash(text));
                    }
                }
            }
        }
        signal.set(result.clone());
        match action {
            Some(ExitAction::Crash(text)) => {
                log::error(format_args!("fircd: {text}"));
                if self.inner.armed.load(AtomicOrdering::Acquire) {
                    self.publish_status("crash");
                    let info = match result {
                        ExitResult::Exited(info) => info,
                        ExitResult::WaitFailed(_) => ExitInfo {
                            code: None,
                            signal: None,
                        },
                    };
                    let _ = self.crash_tx.send(info);
                }
            }
            Some(ExitAction::NormalExit) => {
                log::info("fircd штатно остановлен извне (B37)");
                if self.inner.armed.load(AtomicOrdering::Acquire) {
                    self.publish_status("exit");
                }
            }
            None => {}
        }
    }

    fn stop_owned_inner(&self) -> Result<bool, Failure> {
        let (control, signal, pid) = {
            let mut state = self.lock_state();
            let Some(process) = state.process.as_mut() else {
                return Ok(false);
            };
            process.stop_requested = true;
            let values = (
                process.control.clone(),
                Arc::clone(&process.signal),
                process.pid,
            );
            state.snapshot.phase = Phase::Stopping;
            values
        };
        let terminate = control.terminate();
        if signal
            .wait_until(Instant::now() + self.timings.stop_grace)
            .is_some()
        {
            return Ok(true);
        }
        let kill = control.kill();
        if signal
            .wait_until(Instant::now() + self.timings.kill_grace)
            .is_some()
        {
            return Ok(true);
        }
        self.lock_state().snapshot.phase = Phase::Failed;
        let mut why = format!("fircd (pid {pid}) не завершился после SIGTERM и SIGKILL");
        if let Err(error) = terminate
            && !matches!(error, TerminateError::NotRunning)
        {
            why.push_str(&format!("; SIGTERM: {error}"));
        }
        if let Err(error) = kill
            && !matches!(error, TerminateError::NotRunning)
        {
            why.push_str(&format!("; SIGKILL: {error}"));
        }
        Err(Failure::new(502, "firc.stop_failed", why))
    }
}

enum ExitAction {
    Crash(String),
    NormalExit,
}

fn exit_text(result: &ExitResult) -> String {
    match result {
        ExitResult::Exited(info) => format!("fircd завершился ({info})"),
        ExitResult::WaitFailed(error) => format!("статус fircd не получен: {error}"),
    }
}

fn holder_is_firc(state: &ExclusiveState) -> bool {
    state
        .holder
        .as_ref()
        .is_some_and(|holder| holder_is_firc_value(holder.as_str()))
}

fn holder_is_firc_value(name: &str) -> bool {
    name == MODULE_NAME
}

fn with_message(mut failure: Failure, message: String) -> Failure {
    failure.message = message;
    failure
}

fn with_reason(what: &str, reason: &str) -> String {
    if reason.is_empty() {
        what.to_owned()
    } else {
        format!("{what}: {reason}")
    }
}

fn release_failure(outcome: ReleaseOutcome) -> Failure {
    match outcome {
        ReleaseOutcome::Released => unreachable!("успешный --release не является отказом"),
        ReleaseOutcome::NotReleased { reason } => Failure::new(
            409,
            "firc.not_released",
            with_reason(
                "очистка правил FIRC не подтверждена: fircd ещё работает или уборка не закончена",
                &reason,
            ),
        ),
        ReleaseOutcome::Unsupported { reason } => Failure::new(
            409,
            "firc.release_unsupported",
            with_reason("fircd не поддерживает --release — обновите FIRC", &reason),
        ),
        ReleaseOutcome::Failed { exit, reason } => Failure::new(
            502,
            "firc.release_failed",
            with_reason(&format!("fircd --release завершился ({exit})"), &reason),
        ),
        ReleaseOutcome::Timeout { reason } => {
            Failure::new(502, "firc.release_failed", format!("fircd --release: {reason}"))
        }
        ReleaseOutcome::Cancelled => {
            Failure::unavailable("fircd --release отменена остановкой модуля")
        }
    }
}

fn release_error_failure(error: ReleaseError) -> Failure {
    Failure::new(502, "firc.release_failed", error.to_string())
}

fn init_failure(error: InitError) -> Failure {
    Failure::new(502, "firc.standalone_failed", error.to_string())
}

fn spawn_failure(error: SpawnError) -> Failure {
    Failure::new(
        502,
        "firc.launch_failed",
        format!("fircd не запущен: {error}"),
    )
}

impl From<std::io::Error> for Failure {
    fn from(error: std::io::Error) -> Self {
        Failure::internal(error.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use awgm_devkit::TmpDir;
    use awgm_proto::testkit::FakeCore;
    use serde_json::{Value, json};
    use std::fs;
    use std::path::Path;
    use std::process::Command;
    use std::sync::Mutex as StdMutex;

    struct Fx {
        d: TmpDir,
        root: PathBuf,
        data_file: PathBuf,
        s99_log: PathBuf,
        proc_log: PathBuf,
        args_log: PathBuf,
        fake: FakeCore,
        manager: Manager,
        crash: mpsc::UnboundedReceiver<ExitInfo>,
        holder: Arc<StdMutex<Option<String>>>,
        delete_fail: Arc<StdMutex<Option<u16>>>,
    }

    impl Drop for Fx {
        fn drop(&mut self) {
            self.manager.shutdown();
        }
    }

    fn script(path: &Path, body: &str) {
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir).unwrap();
        }
        let src = path.with_extension("src");
        fs::write(&src, format!("#!/bin/sh\nset -eu\n{body}\n")).unwrap();
        let status = Command::new("install")
            .arg("-m755")
            .arg(&src)
            .arg(path)
            .status()
            .unwrap();
        assert!(status.success());
        let _ = fs::remove_file(&src);
    }

    fn exclusive_body(holder: &Option<String>) -> Value {
        match holder {
            Some(holder) => json!({"group": "routing", "holder": holder}),
            None => json!({"group": "routing"}),
        }
    }

    fn exclusive_rules(
        fake: &FakeCore,
        holder: Arc<StdMutex<Option<String>>>,
        delete_fail: Arc<StdMutex<Option<u16>>>,
    ) {
        fake.rule("GET", "/exclusive", 200, exclusive_body(&holder.lock().unwrap()));
        let f = fake.clone();
        let h = Arc::clone(&holder);
        fake.on("POST", "/exclusive", move |_| {
            let mut guard = h.lock().unwrap();
            let (status, body) = match guard.as_deref() {
                None => {
                    *guard = Some("firc".to_owned());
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
        let d = Arc::clone(&delete_fail);
        fake.on("DELETE", "/exclusive", move |_| {
            if let Some(status) = *d.lock().unwrap() {
                f.rule(
                    "DELETE",
                    "/exclusive",
                    status,
                    json!({"code": "internal", "message": "delete failed"}),
                );
                return;
            }
            *h.lock().unwrap() = None;
            f.rule("GET", "/exclusive", 200, exclusive_body(&None));
            f.rule("DELETE", "/exclusive", 204, json!(null));
        });
        fake.rule("DELETE", "/exclusive", 204, json!(null));
    }

    impl Fx {
        async fn new(name: &str) -> Fx {
            Fx::build(name, None).await
        }

        async fn owner_awgm(name: &str) -> Fx {
            Fx::build(name, Some(Owner::Awgm)).await
        }

        async fn build(name: &str, owner: Option<Owner>) -> Fx {
            let d = TmpDir::new(name);
            let root = d.join("root");
            let run = d.join("run");
            let data_file = d.join("data/firc.json");
            fs::create_dir_all(root.join("opt/lib/opkg/info")).unwrap();
            fs::create_dir_all(root.join("opt/bin")).unwrap();
            fs::create_dir_all(root.join("opt/etc/firc")).unwrap();
            fs::create_dir_all(root.join("opt/etc/init.d")).unwrap();
            fs::create_dir_all(run.parent().unwrap()).unwrap();
            fs::create_dir_all(&run).unwrap();
            fs::create_dir_all(data_file.parent().unwrap()).unwrap();
            fs::write(
                root.join("opt/lib/opkg/info/firc.control"),
                "Package: firc\nVersion: 0.10.0-1\n",
            )
            .unwrap();
            fs::write(root.join("opt/etc/firc/firc.conf"), "").unwrap();
            if let Some(owner) = owner {
                let raw = match owner {
                    Owner::Awgm => br#"{"schema":1,"owner":"awgm"}"#.as_slice(),
                    Owner::User => br#"{"schema":1,"owner":"user"}"#.as_slice(),
                };
                fs::write(&data_file, raw).unwrap();
            }
            let fake = FakeCore::start(&d.join("c.sock")).await;
            let holder = Arc::new(StdMutex::new(None));
            let delete_fail = Arc::new(StdMutex::new(None));
            exclusive_rules(&fake, Arc::clone(&holder), Arc::clone(&delete_fail));
            let core = Core::new(d.join("c.sock"), "firc".parse().unwrap());
            let store = awgm_store::load::<Data>(data_file.clone(), crate::FIRC_SCHEMA, |w| log::warn(w)).unwrap();
            let lock = Arc::new(OpLock::default());
            let timings = Timings {
                ready: Duration::from_millis(800),
                release: Duration::from_millis(800),
                stop_standalone: Duration::from_millis(800),
                start_standalone: Duration::from_millis(800),
                stop_grace: Duration::from_millis(200),
                kill_grace: Duration::from_millis(200),
            };
            let (manager, crash) = Manager::with_timings(
                root.clone(),
                run.clone(),
                store.clone(),
                core.clone(),
                lock,
                Handle::current(),
                timings,
            )
            .unwrap();
            let args_log = d.join("args.log");
            let s99_log = d.join("s99.log");
            let proc_log = d.join("proc.log");
            let fx = Fx {
                args_log,
                s99_log,
                proc_log,
                d,
                root,
                data_file,
                fake,
                manager,
                crash,
                holder,
                delete_fail,
            };
            fx.default_s99();
            fx.default_fircd();
            fx
        }

        fn default_s99(&self) {
            let body = format!(
                "printf '%s\\n' \"$$ $*\" >> '{}'\n\
                 if [ -f '{}/s99_mode' ]; then\n\
                   mode=$(cat '{}/s99_mode')\n\
                   case \"$mode\" in\n\
                     stop-fail) echo 'stop failed http://secret/x' >&2; exit 255 ;;\n\
                     start-fail) echo 'start failed http://secret/y' >&2; exit 255 ;;\n\
                     stop-hang) trap '' TERM; while :; do sleep 0.05; done ;;\n\
                     start-hang) sleep 1 ;;\n\
                   esac\n\
                 fi\n\
                 exit 0",
                self.s99_log.display(),
                self.d.display(),
                self.d.display()
            );
            script(&self.root.join("opt/etc/init.d/S99firc"), &body);
        }

        fn fircd_body(&self, start_body: &str, release_body: &str) -> String {
            format!(
                "printf '%s\\n' \"$$ $*\" >> '{}'\n\
                 case \" $* \" in\n\
                   *\" --release \"*)\n\
                     printf '%s\\n' \"release $$\" >> '{}'\n\
                     {release_body}\n\
                     exit 0 ;;\n\
                 esac\n\
                 printf '%s\\n' \"start $$\" >> '{}'\n\
                 {start_body}",
                self.args_log.display(),
                self.proc_log.display(),
                self.proc_log.display()
            )
        }

        fn default_fircd(&self) {
            let start = format!(
                "printf '1' >&3\n\
                 exec 3>&-\n\
                 trap 'printf \"%s\\n\" \"term $$\" >> \"{}\"; exit 0' TERM\n\
                 while :; do sleep 0.05; done",
                self.proc_log.display()
            );
            let release = format!(
                "if [ -f '{}/release_mode' ]; then\n\
                   code=$(cat '{}/release_mode')\n\
                   echo 'release failed http://secret/x' >&2\n\
                   exit \"$code\"\n\
                 fi",
                self.d.display(),
                self.d.display()
            );
            let body = self.fircd_body(&start, &release);
            script(&self.root.join("opt/bin/fircd"), &body);
        }

        fn custom_fircd(&self, start_body: &str) {
            let release = format!(
                "if [ -f '{}/release_mode' ]; then\n\
                   code=$(cat '{}/release_mode')\n\
                   echo 'release failed http://secret/x' >&2\n\
                   exit \"$code\"\n\
                 fi",
                self.d.display(),
                self.d.display()
            );
            let body = self.fircd_body(start_body, &release);
            script(&self.root.join("opt/bin/fircd"), &body);
        }

        fn set_holder(&self, name: Option<&str>) {
            *self.holder.lock().unwrap() = name.map(str::to_owned);
            self.fake
                .rule("GET", "/exclusive", 200, exclusive_body(&self.holder.lock().unwrap()));
        }

        fn control(&self, version: &str) {
            fs::write(
                self.root.join("opt/lib/opkg/info/firc.control"),
                format!("Package: firc\nVersion: {version}\n"),
            )
            .unwrap();
        }

        fn remove_package(&self) {
            fs::remove_dir_all(self.root.join("opt/lib/opkg/info")).unwrap();
            let _ = fs::remove_file(self.root.join("opt/bin/fircd"));
        }

        fn s99_mode(&self, mode: &str) {
            fs::write(self.d.join("s99_mode"), mode).unwrap();
        }

        fn release_mode(&self, code: u32) {
            fs::write(self.d.join("release_mode"), code.to_string()).unwrap();
        }

        fn flag(&self) -> bool {
            system::disabled_present(&self.root)
        }

        fn lines(&self, path: &Path) -> Vec<String> {
            fs::read_to_string(path)
                .unwrap_or_default()
                .lines()
                .map(str::to_owned)
                .collect()
        }

        fn args(&self) -> Vec<String> {
            self.lines(&self.args_log)
        }

        fn s99(&self) -> Vec<String> {
            self.lines(&self.s99_log)
        }

        fn proc(&self) -> Vec<String> {
            self.lines(&self.proc_log)
        }

        fn start_pids(&self) -> Vec<u32> {
            self.proc()
                .iter()
                .filter_map(|l| l.strip_prefix("start "))
                .map(|p| p.parse().unwrap())
                .collect()
        }

        fn last_pid(&self) -> u32 {
            *self.start_pids().last().expect("fircd запускался")
        }

        fn publish_reasons(&self) -> Vec<String> {
            self.fake
                .requests()
                .into_iter()
                .filter(|r| r.method == "POST" && r.path == "/events")
                .filter(|r| r.body["resource"] == RESOURCE_STATUS)
                .filter_map(|r| r.body["reason"].as_str().map(str::to_owned))
                .collect()
        }

        async fn block<T: Send + 'static>(&self, f: impl FnOnce(&Manager) -> T + Send + 'static) -> T {
            let m = self.manager.clone();
            tokio::task::spawn_blocking(move || f(&m)).await.unwrap()
        }

        async fn adopt(&self) -> Result<(), Failure> {
            self.block(Manager::adopt).await
        }

        async fn return_to_user(&self) -> Result<(), Failure> {
            self.block(Manager::return_to_user).await
        }

        async fn enable(&self) -> Result<(), Failure> {
            self.block(Manager::enable).await
        }

        async fn disable(&self) -> Result<(), Failure> {
            self.block(Manager::disable).await
        }

        async fn restart(&self) -> Result<(), Failure> {
            self.block(Manager::restart).await
        }

        async fn set_owner(&self, owner: Owner) {
            self.block(move |m| m.set_owner(owner)).await.unwrap();
        }
    }

    fn dead(pid: u32) -> bool {
        // SAFETY: kill с сигналом 0 проверяет существование процесса и не разыменовывает память.
        let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
        rc != 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
    }

    fn signal(pid: u32, sig: libc::c_int) {
        // SAFETY: pid принадлежит дочернему процессу теста.
        assert_eq!(0, unsafe { libc::kill(pid as libc::pid_t, sig) });
    }

    // B13/B32: отсутствие записи о владельце означает пользователя; adopt пишет
    // awgm, ставит метку, берёт право группы и запускает существующий fircd с
    // точными аргументами (B10, B35).
    #[tokio::test]
    async fn b32_b35_adopt_stores_owner_flag_right_and_starts_existing_fircd() {
        let fx = Fx::new("adopt-ok").await;
        assert_eq!(fx.manager.owner(), Owner::User);
        assert!(!fx.data_file.exists());

        fx.adopt().await.expect("adopt");
        assert_eq!(fx.manager.owner(), Owner::Awgm);
        let raw: Value = serde_json::from_slice(&fs::read(&fx.data_file).unwrap()).unwrap();
        assert_eq!(raw, json!({"schema": 1, "owner": "awgm"}));
        assert!(fx.flag());
        assert_eq!(fx.holder.lock().unwrap().as_deref(), Some("firc"));
        assert!(fx.manager.snapshot().running());
        let args = fx.args();
        assert_eq!(args.len(), 1, "{args:?}");
        let expected = format!(
            "--config {} --output-floor error --ready-fd 3",
            fx.root.join("opt/etc/firc/firc.conf").display()
        );
        assert!(args[0].ends_with(&expected), "{args:?}");
        let s99 = fx.s99();
        assert_eq!(s99.len(), 1, "{s99:?}");
        assert!(s99[0].ends_with(" stop"), "{s99:?}");
        assert!(fx.publish_reasons().contains(&"adopt".to_owned()));
        let pid = fx.last_pid();
        signal(pid, libc::SIGTERM);
        fx.manager.shutdown();
        assert!(dead(pid));
    }

    // B4/B9/B32: adopt не трогает систему при отсутствующем или неподдерживаемом
    // пакете и при праве группы у другого модуля (B7).
    #[tokio::test]
    async fn b32_adopt_refuses_bad_package_or_foreign_right_without_changes() {
        let fx = Fx::new("adopt-refuse").await;
        fx.control("0.9.2-1");
        let error = fx.adopt().await.unwrap_err();
        assert_eq!((error.status, error.code.as_str()), (409, "firc.not_ready"), "{error:?}");
        assert_eq!(fx.manager.owner(), Owner::User);
        assert!(!fx.data_file.exists());
        assert!(!fx.flag());
        assert!(fx.args().is_empty() && fx.s99().is_empty());
        assert!(!fx.fake.requests().iter().any(|r| r.path == "/exclusive"));

        fx.remove_package();
        let error = fx.adopt().await.unwrap_err();
        assert_eq!((error.status, error.code.as_str()), (409, "firc.not_ready"));
        assert!(fx.s99().is_empty() && fx.args().is_empty());

        let fx = Fx::new("adopt-foreign").await;
        fx.set_holder(Some("shoes"));
        let error = fx.adopt().await.unwrap_err();
        assert_eq!((error.status, error.code.as_str()), (409, "conflict"));
        assert_eq!(error.details, Some(json!({"holder": "shoes"})));
        assert_eq!(fx.manager.owner(), Owner::User);
        assert!(!fx.flag());
        assert!(fx.args().is_empty() && fx.s99().is_empty());
    }

    // B32: не остановился внешний экземпляр — владелец и метка прежние, право
    // группы возвращено, fircd не запущен (B7).
    #[tokio::test]
    async fn b32_adopt_stop_failure_rolls_back_flag_and_right() {
        let fx = Fx::new("adopt-stop-fail").await;
        fx.s99_mode("stop-fail");
        let error = fx.adopt().await.unwrap_err();
        assert_eq!((error.status, error.code.as_str()), (502, "firc.standalone_failed"));
        assert!(error.message.contains("stop failed [url]"), "{}", error.message);
        assert_eq!(fx.manager.owner(), Owner::User);
        assert!(!fx.flag());
        assert_eq!(*fx.holder.lock().unwrap(), None);
        assert!(fx.args().is_empty());
        let s99 = fx.s99();
        assert_eq!(s99.len(), 1, "{s99:?}");
        assert!(s99[0].ends_with(" stop"));
        assert!(!s99.iter().any(|l| l.ends_with(" start")));
        assert_eq!(fx.manager.snapshot().last_error.as_deref(), Some(error.message.as_str()));
        assert!(fx.publish_reasons().contains(&"adopt".to_owned()));
    }

    // B32: сбой после остановки внешнего процесса (fircd не готов) откатывает
    // метку, право и возвращает отдельную службу; процесс перехвачен и не живёт.
    #[tokio::test]
    async fn b32_adopt_start_failure_restores_standalone_and_reaps_child() {
        let fx = Fx::new("adopt-start-fail").await;
        fx.custom_fircd("exit 7");
        let error = fx.adopt().await.unwrap_err();
        assert_eq!((error.status, error.code.as_str()), (502, "firc.launch_failed"));
        assert!(error.message.contains("fircd не готов"), "{}", error.message);
        assert_eq!(fx.manager.owner(), Owner::User);
        assert!(!fx.data_file.exists());
        assert!(!fx.flag());
        assert_eq!(*fx.holder.lock().unwrap(), None);
        let s99 = fx.s99();
        assert!(s99.iter().any(|l| l.ends_with(" stop")), "{s99:?}");
        assert!(s99.iter().any(|l| l.ends_with(" start")), "{s99:?}");
        assert_eq!(fx.start_pids().len(), 1);
        assert!(dead(fx.last_pid()));
    }

    // B13/B32/B33: ошибка записи файла данных после запуска fircd откатывает
    // запуск, метку, право и возвращает отдельную службу (частичный успех).
    #[tokio::test]
    async fn b32_adopt_store_failure_stops_child_and_rolls_back() {
        let fx = Fx::new("adopt-store-fail").await;
        let part = fx.data_file.with_file_name("firc.json.part");
        fs::create_dir_all(part.join("block")).unwrap();
        let error = fx.adopt().await.unwrap_err();
        assert_eq!(error.code, "internal", "{error:?}");
        assert_eq!(fx.manager.owner(), Owner::User);
        assert!(!fx.flag());
        assert_eq!(*fx.holder.lock().unwrap(), None);
        assert!(!fx.manager.snapshot().running());
        let pids = fx.start_pids();
        assert_eq!(pids.len(), 1);
        assert!(dead(pids[0]));
        let s99 = fx.s99();
        assert!(s99.iter().any(|l| l.ends_with(" stop")));
        assert!(s99.iter().any(|l| l.ends_with(" start")));
    }

    // B36/B25: возврат пользователю останавливает дочерний fircd, подтверждает
    // --release (не --purge), снимает метку, освобождает право, пишет user и
    // запускает S99firc; процесс перехвачен.
    #[tokio::test]
    async fn b36_return_runs_release_frees_right_and_starts_standalone() {
        let mut fx = Fx::new("return-ok").await;
        fx.adopt().await.unwrap();
        let pid = fx.last_pid();
        fx.return_to_user().await.expect("return");
        assert_eq!(fx.manager.owner(), Owner::User);
        let raw: Value = serde_json::from_slice(&fs::read(&fx.data_file).unwrap()).unwrap();
        assert_eq!(raw, json!({"schema": 1, "owner": "user"}));
        assert!(!fx.flag());
        assert_eq!(*fx.holder.lock().unwrap(), None);
        assert!(!fx.manager.snapshot().running());
        assert!(dead(pid));
        let args = fx.args();
        assert_eq!(args.len(), 2, "{args:?}");
        let release = format!(
            "--config {} --release",
            fx.root.join("opt/etc/firc/firc.conf").display()
        );
        assert!(args[1].ends_with(&release), "{args:?}");
        assert!(!args[1].contains("--purge"), "{args:?}");
        let s99 = fx.s99();
        assert!(s99.iter().any(|l| l.ends_with(" stop")), "{s99:?}");
        assert!(s99.iter().any(|l| l.ends_with(" start")), "{s99:?}");
        assert!(fx.publish_reasons().contains(&"return".to_owned()));
        assert!(fx.crash.try_recv().is_err(), "штатная остановка — не авария");
    }

    // B36: S99firc не запустился — владелец уже пользователь, метка снята,
    // право освобождено, модуль процесс не поднимает, причина в ответе.
    #[tokio::test]
    async fn b36_return_standalone_failure_keeps_owner_user_and_no_managed_process() {
        let fx = Fx::new("return-s99-fail").await;
        fx.adopt().await.unwrap();
        fx.s99_mode("start-fail");
        let error = fx.return_to_user().await.unwrap_err();
        assert_eq!((error.status, error.code.as_str()), (502, "firc.standalone_failed"));
        assert!(error.message.contains("start failed [url]"), "{}", error.message);
        assert_eq!(fx.manager.owner(), Owner::User);
        assert!(!fx.flag());
        assert_eq!(*fx.holder.lock().unwrap(), None);
        assert!(!fx.manager.snapshot().running());
        assert_eq!(fx.start_pids().len(), 1, "второй fircd не поднят");
        assert!(dead(fx.last_pid()));
        assert!(fx.publish_reasons().contains(&"return".to_owned()));
    }

    // B25/B36: отказ --release оставляет владельца AWGM, метку и право, а
    // работавший fircd восстанавливается (rollback частичного успеха).
    #[tokio::test]
    async fn b25_b36_return_release_failure_rolls_back_to_running_managed() {
        let fx = Fx::new("return-release-fail").await;
        fx.adopt().await.unwrap();
        let old = fx.last_pid();
        fx.release_mode(1);
        let error = fx.return_to_user().await.unwrap_err();
        assert_eq!((error.status, error.code.as_str()), (409, "firc.not_released"));
        assert!(error.message.contains("release failed [url]"), "{}", error.message);
        assert_eq!(fx.manager.owner(), Owner::Awgm);
        assert!(fx.flag());
        assert_eq!(fx.holder.lock().unwrap().as_deref(), Some("firc"));
        assert!(fx.manager.snapshot().running());
        assert!(dead(old));
        assert_eq!(fx.start_pids().len(), 2);
        assert!(!fx.s99().iter().any(|l| l.ends_with(" start")));
    }

    // B32/B36: возврат при владельце-пользователе отказывает и ничего не трогает.
    #[tokio::test]
    async fn b32_return_refuses_user_owner_without_changes() {
        let fx = Fx::new("return-user").await;
        let error = fx.return_to_user().await.unwrap_err();
        assert_eq!((error.status, error.code.as_str()), (409, "firc.owner_user"));
        assert_eq!(fx.manager.owner(), Owner::User);
        assert!(!fx.data_file.exists());
        assert!(!fx.flag());
        assert!(fx.args().is_empty() && fx.s99().is_empty());
    }

    // B7/B9/B10/B32: enable требует владельца AWGM и готовый пакет, берёт право
    // через /exclusive, ставит метку и запускает fircd; повтор не запускает второй.
    #[tokio::test]
    async fn b7_b9_b10_enable_requires_owner_package_and_takes_right_once() {
        let fx = Fx::new("enable-ok").await;
        assert_eq!(fx.enable().await.unwrap_err().code, "firc.owner_user");
        assert!(fx.args().is_empty() && fx.s99().is_empty());
        assert!(!fx.fake.requests().iter().any(|r| r.path == "/exclusive"));

        fx.set_owner(Owner::Awgm).await;
        fx.control("0.9.2-1");
        assert_eq!(fx.enable().await.unwrap_err().code, "firc.not_ready");
        assert!(fx.args().is_empty());
        assert!(!fx.fake.requests().iter().any(|r| r.method == "POST" && r.path == "/exclusive"));

        fx.control("0.10.0-1");
        fx.enable().await.expect("enable");
        assert!(fx.flag());
        assert_eq!(fx.holder.lock().unwrap().as_deref(), Some("firc"));
        assert_eq!(fx.start_pids().len(), 1);
        assert!(fx.manager.snapshot().running());
        assert!(fx.publish_reasons().contains(&"enable".to_owned()));

        fx.enable().await.expect("повторный enable идемпотентен");
        assert_eq!(fx.start_pids().len(), 1, "второй экземпляр fircd не запускается");
        assert_eq!(
            fx.fake.requests().iter().filter(|r| r.method == "POST" && r.path == "/exclusive").count(),
            1
        );
    }

    // B7: право группы у другого модуля — отказ 409 с деталями ядра, fircd не
    // запускается и метка не меняется.
    #[tokio::test]
    async fn b7_enable_refuses_foreign_right_without_changes() {
        let fx = Fx::owner_awgm("enable-foreign").await;
        fx.set_holder(Some("shoes"));
        let error = fx.enable().await.unwrap_err();
        assert_eq!((error.status, error.code.as_str()), (409, "conflict"));
        assert_eq!(error.details, Some(json!({"holder": "shoes"})));
        assert!(fx.args().is_empty());
        assert!(!fx.flag());
        assert_eq!(fx.holder.lock().unwrap().as_deref(), Some("shoes"));
    }

    // B7/B25: сбой запуска после получения права подтверждает --release и
    // возвращает право; второй fircd не остаётся.
    #[tokio::test]
    async fn b25_enable_launch_failure_releases_traffic_then_right() {
        let fx = Fx::owner_awgm("enable-launch-fail").await;
        fx.custom_fircd("exit 7");
        let error = fx.enable().await.unwrap_err();
        assert_eq!((error.status, error.code.as_str()), (502, "firc.launch_failed"));
        assert_eq!(fx.holder.lock().unwrap().as_deref(), None);
        let args = fx.args();
        assert_eq!(args.len(), 2, "{args:?}");
        assert!(args[1].ends_with(&format!(
            "--config {} --release",
            fx.root.join("opt/etc/firc/firc.conf").display()
        )));
        assert!(!args[1].contains("--purge"));
        assert!(dead(fx.last_pid()));
        assert_eq!(fx.manager.owner(), Owner::Awgm);
    }

    // B25: если подтвердить освобождение не вышло, право остаётся за FIRC
    // (другой движок не включается), причина в ответе.
    #[tokio::test]
    async fn b25_enable_failure_keeps_right_when_release_fails() {
        let fx = Fx::owner_awgm("enable-release-fail").await;
        fx.custom_fircd("exit 7");
        fx.release_mode(1);
        let error = fx.enable().await.unwrap_err();
        assert_eq!(error.code, "firc.launch_failed");
        assert!(error.message.contains("высвобождение трафика"), "{}", error.message);
        assert_eq!(fx.holder.lock().unwrap().as_deref(), Some("firc"));
        assert!(!fx.manager.snapshot().running());
    }

    // B7/B25: отказ поставить метку после получения права подтверждает
    // освобождение трафика (`--release`) и возвращает право; fircd не стартует.
    #[tokio::test]
    async fn b25_enable_flag_failure_releases_taken_right() {
        let fx = Fx::owner_awgm("enable-flag-fail").await;
        let flag = fx.root.join("opt/etc/firc/disabled");
        std::os::unix::fs::symlink(fx.d.join("nowhere/flag"), &flag).unwrap();
        let error = fx.enable().await.unwrap_err();
        assert_eq!((error.status, error.code.as_str()), (500, "internal"), "{error:?}");
        assert!(error.message.contains("метка"), "{}", error.message);
        assert_eq!(fx.holder.lock().unwrap().as_deref(), None);
        let args = fx.args();
        assert_eq!(args.len(), 1, "{args:?}");
        assert!(args[0].ends_with("--release"), "{args:?}");
        assert_eq!(fx.start_pids().len(), 0);
        assert!(fx.manager.snapshot().last_error.unwrap().contains("метка"));
    }

    // B8/B25/B32: disable останавливает дочерний fircd, подтверждает --release
    // и освобождает право; владелец и метка остаются AWGM, sing-box не трогаем.
    #[tokio::test]
    async fn b8_b25_disable_stops_child_releases_and_frees_right() {
        let mut fx = Fx::new("disable-ok").await;
        fx.adopt().await.unwrap();
        let pid = fx.last_pid();
        fx.disable().await.expect("disable");
        assert_eq!(fx.manager.owner(), Owner::Awgm);
        assert!(fx.flag());
        assert_eq!(*fx.holder.lock().unwrap(), None);
        assert!(!fx.manager.snapshot().running());
        assert!(dead(pid));
        let args = fx.args();
        assert_eq!(args.len(), 2, "{args:?}");
        assert!(args[1].ends_with(&format!(
            "--config {} --release",
            fx.root.join("opt/etc/firc/firc.conf").display()
        )));
        assert!(!fx.s99().iter().any(|l| l.ends_with(" start")), "S99firc не используется");
        assert!(fx.publish_reasons().contains(&"disable".to_owned()));
        assert!(fx.crash.try_recv().is_err());
    }

    // B25/B33: отказ --release сохраняет право, владельца и метку; работавший
    // fircd восстанавливается, а не остаётся молча выключенным.
    #[tokio::test]
    async fn b25_disable_release_failure_keeps_right_and_restores_process() {
        let fx = Fx::new("disable-release-fail").await;
        fx.adopt().await.unwrap();
        fx.release_mode(2);
        let error = fx.disable().await.unwrap_err();
        assert_eq!((error.status, error.code.as_str()), (409, "firc.release_unsupported"));
        assert!(error.message.contains("обновите FIRC"), "{}", error.message);
        assert_eq!(fx.holder.lock().unwrap().as_deref(), Some("firc"));
        assert_eq!(fx.manager.owner(), Owner::Awgm);
        assert!(fx.flag());
        assert!(fx.manager.snapshot().running());
        assert_eq!(fx.start_pids().len(), 2);
        assert!(fx.publish_reasons().contains(&"disable".to_owned()));
    }

    // B32: disable при владельце-пользователе отказывает, не запуская и не
    // останавливая S99firc/S99.
    #[tokio::test]
    async fn b32_disable_refuses_user_owner_without_changes() {
        let fx = Fx::new("disable-user").await;
        fx.set_holder(Some("firc"));
        let error = fx.disable().await.unwrap_err();
        assert_eq!((error.status, error.code.as_str()), (409, "firc.owner_user"));
        assert_eq!(fx.holder.lock().unwrap().as_deref(), Some("firc"));
        assert!(fx.args().is_empty() && fx.s99().is_empty());
        assert!(!fx.flag());
    }

    // B6/B35: зависший fircd игнорирует SIGTERM — менеджер добивает SIGKILL в
    // пределах срока, перехватывает процесс и завершает disable.
    #[tokio::test]
    async fn b6_disable_kills_hung_managed_process_after_bounded_grace() {
        let fx = Fx::new("disable-hung").await;
        fx.custom_fircd(
            "printf '1' >&3\nexec 3>&-\ntrap '' TERM\nwhile :; do sleep 0.05; done",
        );
        fx.adopt().await.unwrap();
        let pid = fx.last_pid();
        fx.disable().await.expect("disable убивает зависший процесс");
        assert!(dead(pid));
        assert!(!fx.manager.snapshot().running());
        assert_eq!(*fx.holder.lock().unwrap(), None);
        assert_eq!(fx.args().len(), 2);
    }

    // B10/B33: restart останавливает старый fircd и запускает новый, не меняя
    // владельца, метку и право; --release не зовётся.
    #[tokio::test]
    async fn b10_restart_stops_old_and_starts_new_without_release() {
        let fx = Fx::new("restart-ok").await;
        fx.adopt().await.unwrap();
        let old = fx.last_pid();
        fx.restart().await.expect("restart");
        let pids = fx.start_pids();
        assert_eq!(pids.len(), 2, "{pids:?}");
        assert!(dead(old));
        assert!(!dead(pids[1]));
        assert_eq!(fx.holder.lock().unwrap().as_deref(), Some("firc"));
        assert!(fx.flag());
        assert_eq!(fx.manager.owner(), Owner::Awgm);
        assert!(!fx.args().iter().any(|a| a.contains("--release")));
        assert!(fx.manager.snapshot().running());
    }

    // B7: restart отказывает, когда право группы не у FIRC, и не трогает процесс.
    #[tokio::test]
    async fn b7_restart_refuses_when_not_selected() {
        let fx = Fx::owner_awgm("restart-not-selected").await;
        let error = fx.restart().await.unwrap_err();
        assert_eq!((error.status, error.code.as_str()), (409, "firc.not_enabled"));
        assert!(fx.args().is_empty());
        assert!(!fx.flag());
    }

    // B10/B11: сбой запуска при restart не освобождает право и не оставляет
    // второй экземпляр; прежний процесс уже остановлен, причина в состоянии.
    #[tokio::test]
    async fn b10_restart_launch_failure_keeps_right_and_reports_error() {
        let mut fx = Fx::new("restart-launch-fail").await;
        fx.adopt().await.unwrap();
        let old = fx.last_pid();
        let counter = fx.d.join("count");
        let start = format!(
            "n=0\n[ -f '{}' ] && n=$(cat '{}')\nn=$((n+1))\necho \"$n\" > '{}'\n\
             if [ \"$n\" -gt 1 ]; then exit 7; fi\n\
             printf '1' >&3\nexec 3>&-\n\
             trap 'exit 0' TERM\nwhile :; do sleep 0.05; done",
            counter.display(),
            counter.display(),
            counter.display()
        );
        fx.custom_fircd(&start);
        fs::write(&counter, "1").unwrap();
        let error = fx.restart().await.unwrap_err();
        assert_eq!(error.code, "firc.launch_failed");
        assert!(dead(old));
        assert_eq!(fx.holder.lock().unwrap().as_deref(), Some("firc"));
        assert!(!fx.manager.snapshot().running());
        assert_eq!(fx.start_pids().len(), 2);
        assert!(dead(fx.last_pid()));
        assert!(fx.manager.snapshot().last_error.is_some());
        assert!(fx.crash.try_recv().is_err());
    }

    // B37: штатный внешний выход fircd (код 0) — состояние «остановлен», без
    // перезапуска и без аварийного сигнала; событие firc.status уходит.
    #[tokio::test]
    async fn b37_external_normal_exit_stops_without_restart_or_crash() {
        let mut fx = Fx::new("external-normal").await;
        fx.adopt().await.unwrap();
        fx.manager.mark_ready();
        let pid = fx.last_pid();
        let (tx, mut rx) = mpsc::unbounded_channel();
        fx.fake.on("POST", "/events", move |r| {
            if r.body["resource"] == RESOURCE_STATUS && r.body["reason"] == "exit" {
                let _ = tx.send(());
            }
        });
        signal(pid, libc::SIGTERM);
        rx.recv().await.expect("firc.status exit");
        assert!(!fx.manager.snapshot().running());
        assert_eq!(fx.manager.snapshot().last_error, None);
        assert_eq!(fx.start_pids().len(), 1, "штатно остановленный извне не перезапускается");
        assert!(fx.crash.try_recv().is_err());
        assert!(dead(pid));
    }

    // B11: аварийный сигнал после готовности модуля — состояние failed с
    // причиной, событие firc.status и сигнал ядру на один перезапуск; сам
    // модуль второй fircd не поднимает.
    #[tokio::test]
    async fn b11_crash_signal_notifies_core_and_does_not_restart() {
        let mut fx = Fx::new("crash-signal").await;
        fx.adopt().await.unwrap();
        fx.manager.mark_ready();
        let pid = fx.last_pid();
        signal(pid, libc::SIGKILL);
        let info = fx.crash.recv().await.expect("сигнал аварии");
        assert_eq!(info.signal, Some(libc::SIGKILL));
        assert_eq!(fx.manager.snapshot().phase, Phase::Failed);
        assert!(!fx.manager.snapshot().running());
        assert!(fx.manager.snapshot().last_error.unwrap().contains("сигнал 9"));
        assert_eq!(fx.start_pids().len(), 1, "менеджер сам не перезапускает");
        assert!(fx.publish_reasons().contains(&"crash".to_owned()));
        assert!(dead(pid));
    }

    // B11: ненулевой код внешнего завершения — тоже падение, а не штатный стоп.
    #[tokio::test]
    async fn b11_crash_nonzero_exit_notifies_core() {
        let mut fx = Fx::new("crash-code").await;
        fx.custom_fircd(
            "printf '1' >&3\nexec 3>&-\ntrap 'exit 7' TERM\nwhile :; do sleep 0.05; done",
        );
        fx.adopt().await.unwrap();
        fx.manager.mark_ready();
        signal(fx.last_pid(), libc::SIGTERM);
        let info = fx.crash.recv().await.expect("сигнал аварии");
        assert_eq!(info.code, Some(7));
        assert!(fx.manager.snapshot().last_error.unwrap().contains("код 7"));
    }

    // B11/B37: ожидаемая остановка с ненулевым кодом — не авария и не повод
    // для перезапуска.
    #[tokio::test]
    async fn b11_expected_stop_with_nonzero_code_is_not_crash() {
        let mut fx = Fx::new("expected-nonzero").await;
        let start = format!(
            "printf '1' >&3\nexec 3>&-\n\
             trap 'printf \"%s\\n\" \"term $$\" >> \"{}\"; exit 7' TERM\n\
             while :; do sleep 0.05; done",
            fx.proc_log.display()
        );
        fx.custom_fircd(&start);
        fx.adopt().await.unwrap();
        fx.manager.mark_ready();
        fx.disable().await.expect("disable");
        assert!(fx.crash.try_recv().is_err());
        assert_eq!(fx.manager.snapshot().phase, Phase::Stopped);
    }

    // B7/B12/B32/B37: приведение на старте идемпотентно: владелец AWGM и право
    // FIRC при готовом пакете ставят метку и запускают fircd; при праве другого
    // модуля ничего не запускается; владелец-пользователь не трогается вовсе.
    #[tokio::test]
    async fn b32_b7_b37_start_convergence_is_idempotent_and_obeys_right() {
        let fx = Fx::owner_awgm("converge").await;
        fx.set_holder(Some("firc"));
        fx.block(|m| m.converge_on_start()).await.expect("converge");
        assert!(fx.flag());
        assert!(fx.manager.snapshot().running());
        assert_eq!(fx.start_pids().len(), 1);
        // Повторное приведение при уже запущенном процессе не поднимает второй.
        fx.block(|m| m.converge_on_start()).await.expect("повтор");
        assert_eq!(fx.start_pids().len(), 1);

        let fx = Fx::owner_awgm("converge-other").await;
        fx.set_holder(Some("shoes"));
        fx.block(|m| m.converge_on_start()).await.expect("converge-other");
        assert!(fx.flag(), "у владельца AWGM метка стоит");
        assert!(fx.args().is_empty());
        assert!(!fx.manager.snapshot().running());

        let fx = Fx::new("converge-user").await;
        fx.set_holder(Some("firc"));
        fx.block(|m| m.converge_on_start()).await.expect("converge-user");
        assert!(!fx.flag());
        assert!(fx.args().is_empty());
        assert!(fx.s99().is_empty());
        assert!(!fx.fake.requests().iter().any(|r| r.path == "/exclusive"));
    }

    // B32/B13: владелец-пользователь по умолчанию; явная запись user и чужие
    // значения поля разбираются как файл данных модуля.
    #[tokio::test]
    async fn b13_owner_absence_means_user_and_user_record_roundtrips() {
        let fx = Fx::new("owner-absent").await;
        assert_eq!(fx.manager.owner(), Owner::User);
        assert!(!fx.data_file.exists());
        let data: Data = serde_json::from_str(r#"{"schema":1}"#).expect("без owner — пользователь");
        assert_eq!(data.owner, Owner::User);
        let data: Data = serde_json::from_str(r#"{"schema":1,"owner":"user"}"#).unwrap();
        assert_eq!(data.owner, Owner::User);
        let data: Data = serde_json::from_str(r#"{"schema":1,"owner":"awgm"}"#).unwrap();
        assert_eq!(data.owner, Owner::Awgm);

        let d = TmpDir::new("owner-bad");
        let path = d.join("firc.json");
        fs::write(&path, br#"{"schema":1,"owner":"nobody"}"#).unwrap();
        let before = fs::read(&path).unwrap();
        assert!(awgm_store::load::<Data>(path.clone(), crate::FIRC_SCHEMA, |w| log::warn(w)).is_err());
        assert_eq!(fs::read(&path).unwrap(), before);
    }

    // B32/B33: D3-обёртки владельца, метки, права и процесса работают под уже
    // взятым замком и не трогают чужое состояние.
    #[tokio::test]
    async fn b32_b33_manager_owner_flag_and_process_wrappers_for_packages() {
        let fx = Fx::new("wrappers").await;
        fx.block(|m| m.set_disabled_flag()).await.unwrap();
        assert!(fx.manager.disabled_flag());
        fx.block(|m| m.clear_disabled_flag()).await.unwrap();
        assert!(!fx.manager.disabled_flag());
        assert_eq!(fx.block(|m| m.right_held()).await, Ok(false));

        fx.set_owner(Owner::Awgm).await;
        assert_eq!(fx.manager.owner(), Owner::Awgm);
        fx.set_holder(Some("firc"));
        assert_eq!(fx.block(|m| m.right_held()).await, Ok(true));
        assert!(!fx.block(|m| m.stop_owned()).await.unwrap());
        assert!(fx.block(|m| m.restore_owned()).await.unwrap());
        assert!(fx.manager.snapshot().running());
        assert!(fx.block(|m| m.stop_owned()).await.unwrap());
        assert!(!fx.manager.snapshot().running());
        // restore_owned при владельце-пользователе ничего не запускает.
        fx.set_owner(Owner::User).await;
        assert!(!fx.block(|m| m.restore_owned()).await.unwrap());
        assert_eq!(
            fx.args().iter().filter(|a| a.contains("--ready-fd")).count(),
            1
        );
    }
    // B36/B25: отказ освобождения права при возврате откатывает метку и
    // работавший принадлежащий процесс; владелец остаётся AWGM.
    #[tokio::test]
    async fn b36_return_free_right_failure_rolls_back_to_running_awgm() {
        let fx = Fx::new("return-free-fail").await;
        fx.adopt().await.unwrap();
        let old = fx.last_pid();
        *fx.delete_fail.lock().unwrap() = Some(500);
        let error = fx.return_to_user().await.unwrap_err();
        assert_eq!((error.status, error.code.as_str()), (500, "internal"), "{error:?}");
        assert!(error.message.contains("delete failed"), "{}", error.message);
        assert_eq!(fx.manager.owner(), Owner::Awgm);
        assert!(fx.flag());
        assert_eq!(fx.holder.lock().unwrap().as_deref(), Some("firc"));
        assert!(fx.manager.snapshot().running());
        assert!(dead(old));
        assert_eq!(fx.start_pids().len(), 2);
        assert!(!fx.s99().iter().any(|l| l.ends_with(" start")));
    }

    // B36/B13: ошибка записи владельца при возврате возвращает метку и право,
    // восстанавливает процесс; владелец остаётся AWGM.
    #[tokio::test]
    async fn b36_return_owner_write_failure_rolls_back() {
        let fx = Fx::new("return-owner-fail").await;
        fx.adopt().await.unwrap();
        let old = fx.last_pid();
        let part = fx.data_file.with_file_name("firc.json.part");
        fs::create_dir_all(part.join("block")).unwrap();
        let error = fx.return_to_user().await.unwrap_err();
        assert_eq!((error.status, error.code.as_str()), (500, "internal"), "{error:?}");
        assert_eq!(fx.manager.owner(), Owner::Awgm);
        assert!(fx.flag());
        assert_eq!(fx.holder.lock().unwrap().as_deref(), Some("firc"));
        assert!(fx.manager.snapshot().running());
        assert!(dead(old));
        assert_eq!(fx.start_pids().len(), 2);
        assert!(!fx.s99().iter().any(|l| l.ends_with(" start")));
    }

    // B36: сбой снятия метки при возврате откатывает процесс и оставляет
    // владельца AWGM с правом FIRC; S99firc не запускается.
    #[tokio::test]
    async fn b36_return_flag_removal_failure_rolls_back() {
        let fx = Fx::new("return-flag-fail").await;
        fx.adopt().await.unwrap();
        let old = fx.last_pid();
        let flag = fx.root.join("opt/etc/firc/disabled");
        fs::remove_file(&flag).unwrap();
        fs::create_dir(&flag).unwrap();
        let error = fx.return_to_user().await.unwrap_err();
        assert_eq!((error.status, error.code.as_str()), (500, "internal"), "{error:?}");
        assert!(error.message.contains("снять метку"), "{}", error.message);
        assert_eq!(fx.manager.owner(), Owner::Awgm);
        assert_eq!(fx.holder.lock().unwrap().as_deref(), Some("firc"));
        assert!(fx.manager.snapshot().running());
        assert!(dead(old));
        assert_eq!(fx.start_pids().len(), 2);
        assert!(!fx.s99().iter().any(|l| l.ends_with(" start")));
    }

    // B33/B35/B6: остановка модуля отменяет ожидание готовности, добивает и
    // перехватывает запускавшийся fircd; второй экземпляр не остаётся.
    #[tokio::test]
    async fn b33_b35_shutdown_cancels_readiness_wait_and_reaps_child() {
        let fx = Fx::new("cancel-ready").await;
        let armed = fx.d.join("armed");
        {
            use std::os::unix::ffi::OsStrExt;
            let raw = std::ffi::CString::new(armed.as_os_str().as_bytes()).unwrap();
            // SAFETY: валидный C-путь, память не сохраняется.
            assert_eq!(0, unsafe { libc::mkfifo(raw.as_ptr(), 0o600) });
        }
        let start = format!(
            "printf x > '{}'\ntrap 'exit 0' TERM\nwhile :; do sleep 0.05; done",
            armed.display()
        );
        fx.custom_fircd(&start);
        let m = fx.manager.clone();
        let adopt = tokio::spawn(async move {
            tokio::task::spawn_blocking(move || m.adopt()).await.unwrap()
        });
        let armed_path = armed.clone();
        tokio::task::spawn_blocking(move || {
            use std::io::Read;
            let mut byte = [0u8; 1];
            std::fs::File::open(&armed_path)
                .unwrap()
                .read_exact(&mut byte)
                .unwrap();
        })
        .await
        .unwrap();
        let m = fx.manager.clone();
        tokio::task::spawn_blocking(move || m.shutdown()).await.unwrap();
        let error = adopt.await.unwrap().unwrap_err();
        assert_eq!(error.code, "firc.launch_failed", "{error:?}");
        assert_eq!(fx.manager.owner(), Owner::User);
        assert!(!fx.flag());
        assert_eq!(*fx.holder.lock().unwrap(), None);
        assert_eq!(fx.start_pids().len(), 1);
        assert!(dead(fx.last_pid()));
    }

}
