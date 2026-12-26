//! Независимая часть пакетных операций FIRC (B31, B33, Q6).
//!
//! Библиотечный слой не управляет меткой `disabled`, остановкой/запуском
//! `fircd`, владением и takeover: эти предусловия остаются вызывающему
//! (B31/B32). Операция — два шага под одним замком [`OpLock`]:
//!
//! 1. «подготовить»: проверка состояния → один `opkg update` → `opkg info` и
//!    выбор записи → минимальная версия и новизна → фид, в списке которого есть
//!    запись → загрузка `awgm-fetch file` → `Version` внутри ipk;
//! 2. «установить»: `opkg install` готового ipk (зависимости разрешает opkg) →
//!    повторное определение состояния пакета.
//!
//! Между шагами вызывающий останавливает `fircd`: маршрутизация не лежит, пока
//! идёт загрузка. Любая ошибка прекращает операцию с текстом и без
//! автоматического повтора.

use std::error::Error;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::command::Limits;
use crate::oplock::{Action, OpGuard, OpLock};
use crate::pkgobtain::{FETCH_LIMITS, Ipk, OPKG_LIMITS, state_with_tail};
use crate::package::{MINIMUM_VERSION, PackageInfo, UnsupportedReason, detect};

/// Отказ пакетной операции.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PackageOpError {
    Busy,
    Refused(String),
    Update(String),
    Info(String),
    Fetch(String),
    Verify(String),
    Install(String),
    Uninstall(String),
    State(String),
}

impl PackageOpError {
    /// Приписать к отказу вывод `opkg update`, если тот был неудачным: причина
    /// часто в нём.
    fn after_update(mut self, update: Option<&str>) -> Self {
        if let Some(update) = update {
            match &mut self {
                Self::Busy => {}
                Self::Refused(m) | Self::Update(m) | Self::Info(m) | Self::Fetch(m) | Self::Verify(m)
                | Self::Install(m) | Self::Uninstall(m) | Self::State(m) => {
                    m.push_str("; до этого не удался opkg update: ");
                    m.push_str(update);
                }
            }
        }
        self
    }
}

impl fmt::Display for PackageOpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Busy => f.write_str("операция с пакетом уже выполняется"),
            Self::Refused(m) => write!(f, "операция отклонена: {m}"),
            Self::Update(m) => write!(f, "opkg update: {m}"),
            Self::Info(m) => write!(f, "opkg info: {m}"),
            Self::Fetch(m) => write!(f, "awgm-fetch: {m}"),
            Self::Verify(m) => write!(f, "проверка артефакта: {m}"),
            Self::Install(m) => write!(f, "opkg install: {m}"),
            Self::Uninstall(m) => write!(f, "opkg remove: {m}"),
            Self::State(m) => write!(f, "состояние пакета: {m}"),
        }
    }
}

impl Error for PackageOpError {}

/// Независимый исполнитель пакетных операций FIRC.
///
/// Операции синхронны; вызывающий модуль запускает их фоновой задачей, чтобы
/// обрыв HTTP-клиента не отменял уже начатую операцию (B33). Идёт ли операция и
/// чем кончилась прежняя, говорит [`OpLock::status`].
#[derive(Debug)]
pub struct PackageOps {
    pub(crate) root: PathBuf,
    pub(crate) dir: PathBuf,
    pub(crate) opkg: PathBuf,
    pub(crate) fetch: Option<PathBuf>,
    pub(crate) lock: Arc<OpLock>,
    pub(crate) opkg_limits: Limits,
    pub(crate) fetch_limits: Limits,
}

impl PackageOps {
    /// `dir` — каталог для ipk. Не `AWGM_RUN_DIR`: тот ядро стирает после выхода
    /// модуля, а `opkg install`, переживший модуль, свой ipk ещё читает. И не
    /// прямо в общем `/tmp`: из каталога ставится пакет, рядом с ним должны
    /// писать только мы. Нет его — создаётся с правами 0700.
    /// `fetch` — `Env::fetch`. `lock` — общий с остальными изменяющими операциями.
    pub fn new(
        root: impl Into<PathBuf>,
        dir: impl Into<PathBuf>,
        opkg: impl Into<PathBuf>,
        fetch: Option<PathBuf>,
        lock: Arc<OpLock>,
    ) -> Self {
        Self {
            root: root.into(),
            dir: dir.into(),
            opkg: opkg.into(),
            fetch,
            lock,
            opkg_limits: OPKG_LIMITS,
            fetch_limits: FETCH_LIMITS,
        }
    }

    /// Подготовить установку; допустима только при отсутствии пакета FIRC.
    pub fn prepare_install(&self) -> Result<Prepared<'_>, PackageOpError> {
        self.prepare_install_with(|| Ok(()))
    }

    /// Подготовить установку после дополнительной проверки, пока замок занят, до
    /// любых команд: предусловия владельца и процесса проверяет вызывающий (B32, B33).
    pub fn prepare_install_with(
        &self,
        precheck: impl FnOnce() -> Result<(), PackageOpError>,
    ) -> Result<Prepared<'_>, PackageOpError> {
        self.prepare(Action::Install, precheck, || self.check_install_state().map(|()| None))
    }

    /// Подготовить обновление; допустимо только при установленном пакете и
    /// версии в фиде новее установленной.
    pub fn prepare_upgrade(&self) -> Result<Prepared<'_>, PackageOpError> {
        self.prepare_upgrade_with(|| Ok(()))
    }

    /// Подготовить обновление после дополнительной проверки, пока замок занят, до
    /// любых команд (B32, B33).
    pub fn prepare_upgrade_with(
        &self,
        precheck: impl FnOnce() -> Result<(), PackageOpError>,
    ) -> Result<Prepared<'_>, PackageOpError> {
        self.prepare(Action::Upgrade, precheck, || self.check_upgrade_state().map(Some))
    }

    fn prepare(
        &self,
        action: Action,
        precheck: impl FnOnce() -> Result<(), PackageOpError>,
        installed: impl FnOnce() -> Result<Option<String>, PackageOpError>,
    ) -> Result<Prepared<'_>, PackageOpError> {
        let mut guard = self.lock.begin(action).ok_or(PackageOpError::Busy)?;
        let mut update = None;
        match installed().and_then(|installed| {
            let fetch = self.fetch.as_deref().ok_or_else(|| {
                PackageOpError::Refused("загрузчик awgm-fetch неизвестен: нет AWGM_FETCH".to_owned())
            })?;
            precheck()?;
            self.obtain(fetch, installed.as_deref(), &mut update)
        }) {
            Ok((ipk, version)) => Ok(Prepared {
                ops: self,
                version,
                update,
                ipk,
                guard,
            }),
            Err(e) => {
                let e = e.after_update(update.as_deref());
                guard.fail(e.to_string());
                Err(e)
            }
        }
    }

    fn check_install_state(&self) -> Result<(), PackageOpError> {
        match self.detect()? {
            PackageInfo::Absent => Ok(()),
            PackageInfo::Ready { version } => Err(PackageOpError::Refused(format!(
                "пакет firc уже установлен (версия {version})"
            ))),
            PackageInfo::Unsupported(reason) => Err(PackageOpError::Refused(format!(
                "пакет firc уже присутствует: {reason}"
            ))),
        }
    }

    fn check_upgrade_state(&self) -> Result<String, PackageOpError> {
        match self.detect()? {
            PackageInfo::Absent => {
                Err(PackageOpError::Refused("пакет firc не установлен".to_owned()))
            }
            PackageInfo::Ready { version } => Ok(version),
            PackageInfo::Unsupported(UnsupportedReason::BinaryWithoutPackage { .. }) => {
                Err(PackageOpError::Refused(
                    "fircd установлен без пакета firc — обновлять нечего".to_owned(),
                ))
            }
            PackageInfo::Unsupported(UnsupportedReason::VersionBelowMinimum { version, .. }) => {
                if version.is_empty() {
                    Err(PackageOpError::Refused(
                        "версия установленного пакета firc не определена".to_owned(),
                    ))
                } else {
                    Ok(version)
                }
            }
        }
    }

    pub(crate) fn detect(&self) -> Result<PackageInfo, PackageOpError> {
        detect(&self.root, MINIMUM_VERSION).map_err(|e| PackageOpError::State(e.to_string()))
    }

    fn install(&self, ipk: &Path, expected: &str) -> Result<(), PackageOpError> {
        let out = self
            .opkg(["install".as_ref(), ipk.as_os_str()])
            .map_err(PackageOpError::Install)?;
        if !out.status.success() {
            return Err(PackageOpError::Install(out.reason()));
        }
        let wrong = match detect(&self.root, MINIMUM_VERSION) {
            Ok(PackageInfo::Ready { version }) if version == expected => return Ok(()),
            Ok(PackageInfo::Ready { version }) => {
                format!("после установки версия {version}, ожидалась {expected}")
            }
            Ok(PackageInfo::Unsupported(reason)) => {
                format!("после установки пакет не поддерживается: {reason}")
            }
            Ok(PackageInfo::Absent) => "после opkg install пакет firc не установлен".to_owned(),
            Err(e) => e.to_string(),
        };
        // `opkg` выходит с 0 и ничего не поставив (нет зависимости): причина — только в выводе.
        Err(state_with_tail(wrong, &out))
    }

}

/// Готовая к установке операция: проверенный ipk и занятый замок.
///
/// Получить её можно только подготовкой, установить — только один раз. Брошенная
/// — удаляет ipk и освобождает замок.
#[must_use = "без install() подготовленное удаляется"]
#[derive(Debug)]
pub struct Prepared<'a> {
    ops: &'a PackageOps,
    version: String,
    update: Option<String>,
    // Поля уничтожаются по порядку: файл — раньше, чем замок достанется следующей операции.
    ipk: Ipk,
    guard: OpGuard<'a>,
}

impl<'a> Prepared<'a> {
    /// Поставить подготовленный пакет и сверить состояние после `opkg`.
    ///
    /// Замок возвращается в обоих исходах: операция не кончилась, пока вызывающий
    /// не запустил или не восстановил `fircd` (B31). Отказ установки в нём уже
    /// записан.
    #[must_use = "вместе с замком кончается операция: сначала запустить или восстановить fircd"]
    pub fn install(self) -> (Result<(), PackageOpError>, OpGuard<'a>) {
        let Self {
            ops,
            version,
            update,
            ipk,
            mut guard,
        } = self;
        let result = ops
            .install(&ipk.0, &version)
            .map_err(|e| e.after_update(update.as_deref()));
        drop(ipk);
        if let Err(e) = &result {
            guard.fail(e.to_string());
        }
        (result, guard)
    }

    /// Отменить подготовленную установку/обновление до `opkg`: ipk удаляется,
    /// причина остаётся в замке до конца операции (B31, B33).
    #[must_use = "замок возвращается вызывающему"]
    pub fn abort(self, error: impl Into<String>) -> OpGuard<'a> {
        let Self { ipk, mut guard, .. } = self;
        drop(ipk);
        guard.fail(error.into());
        guard
    }
}

#[cfg(test)]
#[path = "pkgops_tests.rs"]
mod tests;
