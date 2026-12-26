//! Проверка доступной версии пакета FIRC в фидах opkg (B4, B42).

use std::cmp::Ordering;

use crate::opkg::newest_record;
use crate::package::compare_versions;
use crate::pkgfeed::PACKAGE_NAME;
use crate::pkgops::{PackageOpError, PackageOps};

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
                compare_versions(installed, latest) == Ordering::Less
            }
            _ => false,
        }
    }
}

impl PackageOps {
    /// Версия пакета `firc` в фидах opkg по текущим спискам, без `opkg update` и
    /// без изменения состояния. Пустая или негодная версия — отказ.
    pub fn available_version(&self) -> Result<String, PackageOpError> {
        self.ensure_dir()?;
        let out = self
            .opkg(["info".as_ref(), PACKAGE_NAME.as_ref()])
            .map_err(PackageOpError::Info)?;
        if !out.status.success() {
            return Err(PackageOpError::Info(out.reason()));
        }
        let record = newest_record(&out.stdout, PACKAGE_NAME)
            .map_err(|e| PackageOpError::Info(e.to_string()))?
            .ok_or_else(|| {
                PackageOpError::Info(format!("в фидах opkg нет пакета {PACKAGE_NAME}"))
            })?;
        let version = record.version;
        if version.is_empty()
            || version.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        {
            return Err(PackageOpError::Info(
                "версия пакета firc в opkg info пуста или содержит недопустимые символы".to_owned(),
            ));
        }
        Ok(version)
    }

}
