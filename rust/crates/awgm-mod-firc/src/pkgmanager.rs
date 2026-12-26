//! Оркестрация пакетных операций FIRC поверх независимого слоя [`PackageOps`]
//! и менеджера жизненного цикла (B27, B31–B33, B36).
//!
//! Одна системная операция держит общий [`crate::oplock::OpLock`] через [`PackageOps`] от
//! проверки предусловий и подготовки ipk (маршрутизация в это время работает)
//! до остановки принадлежащего `fircd`, `opkg` и восстановления службы.
//! Изменяющие операции синхронны; модуль запускает их фоновой задачей, чтобы
//! обрыв HTTP-клиента не отменял начатое (B33).

use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::sync::mpsc;
use std::thread;

use awgm_proto::log;
use crate::manager::{Failure, Manager};
use crate::pkgcheck::CheckSnapshot;
use crate::pkgflow::{Inner, Job, action_name};
use crate::pkgops::PackageOps;

/// Каталог для скачанного ipk на роутере: tmpfs, не `AWGM_RUN_DIR` (ядро стирает
/// его после выхода модуля, а `opkg install` может ещё читать ipk). Слой создаёт
/// каталог с правами 0700.
pub const IPK_DIR: &str = "/tmp/awgm-mod-firc-pkg";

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
    /// [`Manager`] (`manager.op_lock()`) (B33). Ошибка запуска потока — отказ
    /// запуска модуля, а не молчаливое принятие операций.
    pub fn new(
        root: PathBuf,
        ipk_dir: PathBuf,
        fetch: Option<PathBuf>,
        manager: Manager,
    ) -> Result<Self, String> {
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
            .map_err(|error| format!("поток пакетных операций: {error}"))?;
        Ok(Self {
            inner,
            jobs,
            accept: Arc::new(Mutex::new(())),
        })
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
        if self.inner.manager.op_lock().status().busy {
            return Err(self.busy(action));
        }
        let _accept = self.accept.lock().unwrap_or_else(PoisonError::into_inner);
        if self.inner.manager.op_lock().status().busy {
            return Err(self.busy(action));
        }
        let (tx, rx) = mpsc::sync_channel(1);
        self.jobs
            .send(Job { action, reply: tx })
            .map_err(|_| Failure::internal("поток пакетных операций остановлен"))?;
        rx.recv()
            .map_err(|_| Failure::internal("пакетная операция не ответила"))?
    }

    fn busy(&self, action: crate::oplock::Action) -> Failure {
        let busy = Failure::busy();
        log::warn(format_args!("{}: {}", action_name(action), busy.message));
        busy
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

#[cfg(test)]
#[path = "pkgmanager_tests.rs"]
mod tests;
