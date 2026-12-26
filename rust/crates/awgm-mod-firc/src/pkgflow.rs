//! Выполнение пакетных операций FIRC под общим замком и восстановление службы (B27, B31–B33, B36).

use std::cell::{Cell, RefCell};
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::mpsc;

use crate::data::Owner;
use awgm_proto::log;
use crate::manager::{Failure, Manager, Phase};
use crate::package::{MINIMUM_VERSION, PackageInfo, UnsupportedReason, detect};
use crate::pkgcheck::CheckSnapshot;
use crate::pkgops::{PackageOpError, PackageOps, Prepared};
use crate::pkgremove::PreparedUninstall;

pub(crate) struct Inner {
    pub(crate) ops: PackageOps,
    pub(crate) manager: Manager,
    pub(crate) root: PathBuf,
    pub(crate) check: Mutex<CheckSnapshot>,
}

pub(crate) struct Job {
    pub(crate) action: crate::oplock::Action,
    pub(crate) reply: mpsc::SyncSender<Result<(), Failure>>,
}

impl Inner {
    pub(crate) fn work(&self, rx: mpsc::Receiver<Job>) {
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

    /// Операция принята исполняющим потоком: под замком, до команд. Подписчики
    /// видят `busy` и действие до конца (B42); успех/отказ публикуют итог.
    fn accepted(&self, action: &str, started: &Cell<bool>, on_started: impl FnOnce()) {
        started.set(true);
        self.manager.publish_status(&format!("{action}-started"));
        on_started();
    }

    fn precheck_result(
        &self,
        action: &str,
        checked: Result<(), Failure>,
        started: &Cell<bool>,
        pre_failure: &RefCell<Option<Failure>>,
        on_started: impl FnOnce(),
    ) -> Result<(), PackageOpError> {
        match checked {
            Ok(()) => {
                self.accepted(action, started, on_started);
                Ok(())
            }
            Err(failure) => {
                let message = failure.message.clone();
                *pre_failure.borrow_mut() = Some(failure);
                Err(PackageOpError::Refused(message))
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

    pub(crate) fn install(&self, on_started: impl FnOnce()) -> Result<(), Failure> {
        self.install_or_upgrade(false, on_started)
    }

    pub(crate) fn upgrade(&self, on_started: impl FnOnce()) -> Result<(), Failure> {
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
            self.precheck_result(action, checked, &started, &pre_failure, on_started)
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
        if let Err(failure) = self.manager.package_set_disabled() {
            return Err(self.abort(action, prepared, failure));
        }
        if prev_owner == Owner::User
            && let Err(mut failure) = self.manager.package_set_owner(Owner::Awgm)
        {
            if !prev_flag
                && let Err(restore) = self.manager.package_clear_disabled()
            {
                failure.message = format!("{}; вернуть метку: {}", failure.message, restore.message);
            }
            return Err(self.abort(action, prepared, failure));
        }
        if let Err(failure) = self.manager.package_stop_owned() {
            return Err(self.abort(action, prepared, failure));
        }

        let (result, mut guard) = prepared.install();
        if let Err(error) = result {
            let mut failure = map_package_failure(error);
            let state = detect(&self.root, MINIMUM_VERSION).ok();
            let old_still_installed = state
                .as_ref()
                .is_some_and(|info| version_matches(info, prev_version.as_deref()));
            if was_running && old_still_installed {
                match self.manager.package_restore_owned() {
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
            match self.manager.package_restore_owned() {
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

    pub(crate) fn uninstall(&self, on_started: impl FnOnce()) -> Result<(), Failure> {
        let started = Cell::new(false);
        let pre_failure = RefCell::new(None);
        let precheck = || -> Result<(), PackageOpError> {
            self.precheck_result(
                "uninstall",
                self.precheck_uninstall(),
                &started,
                &pre_failure,
                on_started,
            )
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
            if let Err(failure) = self.manager.package_set_disabled() {
                return Err(self.abort_uninstall(prepared, failure));
            }
            if let Err(failure) = self.manager.package_stop_owned() {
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
                        && let Err(mark) = self.manager.package_set_disabled()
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
        if let Err(error) = self.manager.package_clear_disabled() {
            errors.push(error.message.clone());
        }
        if let Err(error) = self.manager.package_set_owner(Owner::User) {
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

pub(crate) fn action_name(action: crate::oplock::Action) -> &'static str {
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

fn version_matches(info: &PackageInfo, expected: Option<&str>) -> bool {
    let Some(expected) = expected else {
        return false;
    };
    installed_version(info).is_some_and(|version| version == expected)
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
#[path = "pkgflow_tests.rs"]
mod tests;
