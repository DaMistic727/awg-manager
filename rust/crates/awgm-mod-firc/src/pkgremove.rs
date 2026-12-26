//! Удаление пакета FIRC (B27, B31, B33).

use crate::oplock::{Action, OpGuard};
use crate::package::{MINIMUM_VERSION, PackageInfo, UnsupportedReason, detect};
use crate::pkgfeed::PACKAGE_NAME;
use crate::pkgobtain::state_with_tail;
use crate::pkgops::{PackageOpError, PackageOps};

impl PackageOps {
    /// Подготовить удаление пакета; допустимо только при установленном пакете и
    /// без команд до `remove()`.
    pub fn prepare_uninstall(&self) -> Result<PreparedUninstall<'_>, PackageOpError> {
        self.prepare_uninstall_with(|| Ok(()))
    }

    /// Подготовить удаление после дополнительной проверки (неактивная FIRC,
    /// владелец) до вызова `opkg remove` (B27, B32, B33).
    pub fn prepare_uninstall_with(
        &self,
        precheck: impl FnOnce() -> Result<(), PackageOpError>,
    ) -> Result<PreparedUninstall<'_>, PackageOpError> {
        let mut guard = self.lock.begin(Action::Uninstall).ok_or(PackageOpError::Busy)?;
        if let Err(e) = self.check_uninstall_state().and_then(|()| precheck()) {
            guard.fail(e.to_string());
            return Err(e);
        }
        Ok(PreparedUninstall { ops: self, guard })
    }

    fn check_uninstall_state(&self) -> Result<(), PackageOpError> {
        match self.detect()? {
            PackageInfo::Ready { .. }
            | PackageInfo::Unsupported(UnsupportedReason::VersionBelowMinimum { .. }) => Ok(()),
            PackageInfo::Absent => {
                Err(PackageOpError::Refused("пакет firc не установлен".to_owned()))
            }
            PackageInfo::Unsupported(UnsupportedReason::BinaryWithoutPackage { .. }) => Err(
                PackageOpError::Refused("fircd установлен без пакета firc — удалять нечего".to_owned()),
            ),
        }
    }

    fn remove(&self) -> Result<(), PackageOpError> {
        let out = self
            .opkg(["remove".as_ref(), PACKAGE_NAME.as_ref()])
            .map_err(PackageOpError::Uninstall)?;
        if !out.status.success() {
            return Err(PackageOpError::Uninstall(out.reason()));
        }
        let wrong = match detect(&self.root, MINIMUM_VERSION) {
            Ok(PackageInfo::Absent) => return Ok(()),
            Ok(PackageInfo::Ready { version }) => {
                format!("после opkg remove пакет firc остался (версия {version})")
            }
            Ok(PackageInfo::Unsupported(reason)) => {
                format!("после opkg remove пакет firc остался: {reason}")
            }
            Err(e) => e.to_string(),
        };
        Err(state_with_tail(wrong, &out))
    }
}

/// Подготовленное удаление пакета под тем же замком (B27, B33).
#[must_use = "без remove() замок освобождается только броском значения"]
#[derive(Debug)]
pub struct PreparedUninstall<'a> {
    ops: &'a PackageOps,
    guard: OpGuard<'a>,
}

impl<'a> PreparedUninstall<'a> {
    /// Удалить пакет `firc` и сверить, что он исчез из установки. Замок
    /// возвращается вызывающему в обоих исходах; ошибка уже записана в нём.
    #[must_use = "вместе с замком кончается операция"]
    pub fn remove(self) -> (Result<(), PackageOpError>, OpGuard<'a>) {
        let Self { ops, mut guard } = self;
        let result = ops.ensure_dir().and_then(|()| ops.remove());
        if let Err(e) = &result {
            guard.fail(e.to_string());
        }
        (result, guard)
    }

    /// Отменить удаление до `opkg remove`: причина остаётся в замке (B33).
    #[must_use = "замок возвращается вызывающему"]
    pub fn abort(self, error: impl Into<String>) -> OpGuard<'a> {
        let Self { mut guard, .. } = self;
        guard.fail(error.into());
        guard
    }
}
