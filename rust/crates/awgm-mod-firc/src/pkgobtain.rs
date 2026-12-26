//! Получение и проверка ipk, вызовы команд и каталог загрузки (B31).

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs::{self, DirBuilder};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use awgm_proto::fetch::{FileRequest, exit};

use crate::command::{self, Limits, Output, with_detail};
use crate::ipk::{MAX_IPK, version_from_ipk};
use crate::opkg::newest_record;
use crate::pkgfeed::{PACKAGE_NAME, check_record};
use crate::pkgops::{PackageOpError, PackageOps};

/// Имя скачанного ipk: одно на все версии, поэтому `awgm-fetch` сам удаляет
/// недокачанное от прежней версии, а в каталоге не больше одного ipk.
const IPK: &str = "firc.ipk";
/// Срок одной команды `opkg` (в Go 10 минут давалось на всю операцию): `install`
/// ещё качает зависимости.
///
/// По сроку — SIGINT, а SIGKILL через минуту: базу состояния `opkg install` пишет
/// один раз, в конце, а по SIGINT дописывает её и выходит (opkg-lede,
/// `libopkg/opkg_cmd.c`: `sigint_handler`, `opkg_install_cmd`). Снятый сразу
/// SIGKILL оставил бы файлы поставленных зависимостей без записи в базе, и
/// следующая установка упёрлась бы в «чужие» файлы.
pub(crate) const OPKG_LIMITS: Limits = Limits {
    bound: Duration::from_secs(10 * 60),
    grace: Some(Duration::from_secs(60)),
};
/// Срок загрузки: своего у `awgm-fetch file` нет (MODULES.md §8). Молчащий узел
/// он бросает сам через 30 с, здесь — предел для медленного: 2,2 МиБ на 4 КБ/с.
/// Не успевшее следующая попытка докачает, поэтому SIGKILL — сразу.
pub(crate) const FETCH_LIMITS: Limits = Limits {
    bound: Duration::from_secs(10 * 60),
    grace: None,
};

/// Скачанный ipk: удаляется в любом исходе. Недокачанное рядом — `awgm-fetch`:
/// следующая попытка его продолжит.
#[derive(Debug)]
pub(crate) struct Ipk(pub(crate) PathBuf);

impl Drop for Ipk {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// Ошибка состояния пакета с хвостом вывода `opkg`, если тот что-то сказал.
pub(crate) fn state_with_tail(mut reason: String, out: &Output) -> PackageOpError {
    let tail = out.tail();
    if !tail.is_empty() {
        reason.push_str("; вывод opkg: ");
        reason.push_str(&tail);
    }
    PackageOpError::State(reason)
}

impl PackageOps {
    /// Проверенный ipk и его версия. `update` — вывод неудачного `opkg update`.
    pub(crate) fn obtain(
        &self,
        fetch: &Path,
        installed: Option<&str>,
        update: &mut Option<String>,
    ) -> Result<(Ipk, String), PackageOpError> {
        self.ensure_dir()?;

        // Ровно один update на действие пользователя. Его код — число фидов, списки
        // которых не скачались: сторонний мёртвый фид операцию не срывает.
        let out = self.opkg(["update".as_ref()]).map_err(PackageOpError::Update)?;
        if !out.status.success() {
            *update = Some(out.reason());
        }

        let info = self
            .opkg(["info".as_ref(), PACKAGE_NAME.as_ref()])
            .map_err(PackageOpError::Info)?;
        if !info.status.success() {
            return Err(PackageOpError::Info(info.reason()));
        }
        let record = newest_record(&info.stdout, PACKAGE_NAME)
            .map_err(|e| PackageOpError::Info(e.to_string()))?
            .ok_or_else(|| {
                PackageOpError::Refused(format!("в фидах opkg нет пакета {PACKAGE_NAME}"))
            })?;
        let sha256 = check_record(&record, installed).map_err(PackageOpError::Refused)?;
        let url = self.package_url(&record, &sha256)?;

        let ipk = Ipk(self.dir.join(IPK));
        let request = FileRequest {
            url,
            out: ipk.0.clone(),
            max: MAX_IPK,
            sha256: Some(sha256),
            size: record.size,
            headers: BTreeMap::new(),
            interface: None,
            dns: None,
        };
        self.download(fetch, &request).map_err(PackageOpError::Fetch)?;
        // Сумму и размер сверил загрузчик, иначе файла не было бы.
        let version = version_from_ipk(&ipk.0)
            .map_err(|e| PackageOpError::Verify(format!("пакет не разобран: {e}")))?;
        if version != record.version {
            return Err(PackageOpError::Verify(format!(
                "версия в ipk {version}, ожидалась {}",
                record.version
            )));
        }
        Ok((ipk, version))
    }

    pub(crate) fn ensure_dir(&self) -> Result<(), PackageOpError> {
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&self.dir)
            .map_err(|e| PackageOpError::State(format!("{}: {e}", self.dir.display())))
    }

    pub(crate) fn opkg<const N: usize>(&self, args: [&OsStr; N]) -> Result<Output, String> {
        let mut command = Command::new(&self.opkg);
        command.args(args);
        let out = command::run(command, None, self.opkg_limits, &self.dir)?;
        match &out.cut {
            Some(cut) => Err(with_detail(cut, &out.tail())),
            None => Ok(out),
        }
    }

    fn download(&self, fetch: &Path, request: &FileRequest) -> Result<(), String> {
        let body = serde_json::to_vec(request).map_err(|e| e.to_string())?;
        let mut command = Command::new(fetch);
        command.arg("file");
        let out = command::run(command, Some(&body), self.fetch_limits, &self.dir)?;
        // Только stderr: в stdout — ход загрузки.
        let why = command::tail(&out.stderr);
        if let Some(cut) = &out.cut {
            return Err(with_detail(cut, &why));
        }
        if out.status.success() {
            return Ok(());
        }
        let what = match out.status.code().and_then(|c| u8::try_from(c).ok()) {
            Some(exit::USAGE) => "запрос отклонён",
            Some(exit::DOWNLOAD) => "загрузка не удалась",
            Some(exit::HASH) => "файл не тот, что записан в фиде",
            Some(exit::NO_SPACE) => "нет места",
            Some(exit::TLS) => "сертификат узла не принят",
            _ => "сбой загрузчика",
        };
        Err(with_detail(&format!("{what} ({})", out.exit()), &why))
    }

}
