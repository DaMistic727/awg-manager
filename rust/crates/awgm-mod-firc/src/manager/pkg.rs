//! Шаги менеджера для пакетного слоя D3 (B31–B33, B40).
//!
//! Пакетные операции идут под общим `OpLock`, а эти обёртки считаются
//! активными операциями менеджера: `shutdown` ограниченно ждёт их завершения,
//! а после начала остановки модуля новые шаги получают отказ до побочных
//! эффектов.

use super::*;

impl Manager {
    /// Поставить метку `disabled` (B31, B32) как активный шаг менеджера.
    pub(crate) fn package_set_disabled(&self) -> Result<(), Failure> {
        let _active = self.enter()?;
        system::set_disabled(&self.root)
            .map_err(|error| Failure::internal(format!("метка {}: {error}", self.disabled_path())))
    }

    /// Снять метку `disabled` как активный шаг менеджера.
    pub(crate) fn package_clear_disabled(&self) -> Result<(), Failure> {
        let _active = self.enter()?;
        system::remove_disabled(&self.root)
            .map_err(|error| Failure::internal(format!("метка {}: {error}", self.disabled_path())))
    }

    /// Записать владельца FIRC в файл данных (B13, B32).
    pub(crate) fn package_set_owner(&self, owner: Owner) -> Result<(), Failure> {
        let _active = self.enter()?;
        let before = self.owner();
        match self.write_owner(owner) {
            Ok(()) => {
                if before != owner {
                    self.publish_status("owner");
                }
                Ok(())
            }
            Err(error) => match self.finish_operation("owner", Err(error), true) {
                Ok(()) => unreachable!("ошибка записи владельца не становится успехом"),
                Err(error) => Err(error),
            },
        }
    }

    /// Остановить принадлежащий AWGM `fircd`, не меняя владельца, метку и
    /// право группы. `true` — процесс был и остановлен.
    pub(crate) fn package_stop_owned(&self) -> Result<bool, Failure> {
        let _active = self.enter()?;
        match self.stop_owned_inner(self.timings.stop_operation) {
            Ok(was_running) => {
                if was_running {
                    self.set_last_error(None);
                    self.publish_status("stop");
                }
                Ok(was_running)
            }
            Err(error) => match self.finish_operation("stop", Err(error), true) {
                Ok(()) => unreachable!("ошибка остановки не становится успехом"),
                Err(error) => Err(error),
            },
        }
    }

    /// Запустить принадлежащий AWGM `fircd`, если владелец AWGM, пакет готов,
    /// метка стоит и право группы у FIRC. Иначе `false` без изменений (B31, B37).
    pub(crate) fn package_restore_owned(&self) -> Result<bool, Failure> {
        let _active = self.enter()?;
        let mut touched = false;
        let had_pending = self.pending().is_some();
        let result = self
            .settle_pending(&mut touched)
            .map_err(|error| error.failure)
            .and_then(|()| {
                let ready_deadline = Instant::now() + self.timings.ready_operation;
                self.reconcile_owned(
                    ready_deadline,
                    self.timings.ready_operation,
                    self.timings.stop_operation,
                    None,
                    &mut touched,
                )
            });
        match result {
            Ok(started) => {
                if started || had_pending {
                    self.set_last_error(None);
                    self.publish_status("start");
                }
                Ok(started)
            }
            Err(error) => match self.finish_operation("start", Err(error), touched) {
                Ok(()) => unreachable!("ошибка запуска не становится успехом"),
                Err(error) => Err(error),
            },
        }
    }
}
