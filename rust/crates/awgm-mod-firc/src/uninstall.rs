//! Хук удаления модуля `awgm-mod-firc uninstall` (`MODULES.md` §4, B27, B32,
//! B36). Модуль уже остановлен ядром; хук возвращает FIRC пользователю:
//! снимает метку `disabled`, записывает владельца-пользователя и запускает
//! `S99firc start`, если пакет установлен. Пакет, конфигурация и туннели
//! остаются на месте (B27).

use std::path::Path;

use awgm_proto::env::Env;
use awgm_proto::exit;

use crate::data::{Data, FIRC_SCHEMA, Owner};
use crate::log;
use crate::package::{self, MINIMUM_VERSION, PackageInfo};
use crate::process::ReadyCancel;
use crate::system::{self, MIN_STOP_STANDALONE_TIMEOUT, StartOutcome};

const FAILED: u8 = 1;

/// Хук удаления с корнем `/` (production).
pub async fn uninstall(get: impl Fn(&str) -> Option<String>) -> u8 {
    uninstall_at(Path::new("/"), get).await
}

/// Тот же хук с параметризованным корнем для герметичных тестов.
pub async fn uninstall_at(root: &Path, get: impl Fn(&str) -> Option<String>) -> u8 {
    let env = match Env::read(get) {
        Ok(env) => env,
        Err(error) => {
            log::error(error);
            return exit::CONFIG;
        }
    };
    let store = match awgm_store::load::<Data>(env.data_file.clone(), FIRC_SCHEMA, |w| log::warn(w)) {
        Ok(store) => store,
        Err(error) => {
            log::error(error);
            return exit::CONFIG;
        }
    };
    if store.get().owner != Owner::Awgm {
        // FIRC уже у пользователя: модулю нечего возвращать и незачем
        // запускать/останавливать его службу (B32).
        return exit::OK;
    }

    if let Err(error) = system::remove_disabled(root) {
        log::error(format_args!(
            "снять метку {}: {error}",
            root.join("opt/etc/firc/disabled").display()
        ));
        return FAILED;
    }
    let update = store
        .update(|data| {
            data.owner = Owner::User;
            Ok::<(), std::convert::Infallible>(())
        })
        .await;
    if let Err(error) = update {
        log::error(format_args!("записать владельца: {error}"));
        if let Err(restore) = system::set_disabled(root) {
            log::error(format_args!(
                "вернуть метку {}: {restore}",
                root.join("opt/etc/firc/disabled").display()
            ));
        }
        return FAILED;
    }

    let absent = matches!(
        package::detect(root, MINIMUM_VERSION),
        Ok(PackageInfo::Absent)
    );
    if absent {
        // Пакета FIRC нет — запускать нечего; пакет и его файлы не трогаем.
        return exit::OK;
    }
    let cancel = match ReadyCancel::new() {
        Ok(cancel) => cancel,
        Err(error) => {
            log::error(format_args!("pipe отмены: {error}"));
            return FAILED;
        }
    };
    let timeout = MIN_STOP_STANDALONE_TIMEOUT;
    match system::start_standalone(root, &env.run_dir, timeout, &cancel) {
        Ok(StartOutcome::Ok) => {
            log::info("FIRC возвращён пользователю");
            exit::OK
        }
        Ok(StartOutcome::Failed { exit, reason }) => {
            log::error(format_args!(
                "S99firc start завершился ({exit}){}",
                if reason.is_empty() { String::new() } else { format!(": {reason}") }
            ));
            FAILED
        }
        Ok(StartOutcome::StillStarting) => {
            log::error("S99firc start не завершился до срока; служба продолжает запуск");
            FAILED
        }
        Ok(StartOutcome::Cancelled) => {
            log::error("S99firc start отменён");
            FAILED
        }
        Err(error) => {
            log::error(format_args!("S99firc start: {error}"));
            FAILED
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use awgm_devkit::TmpDir;
    use awgm_proto::env as ev;
    use std::collections::HashMap;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::Command;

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

    struct Fx {
        d: TmpDir,
        root: PathBuf,
        log: PathBuf,
        env: HashMap<&'static str, String>,
    }

    impl Fx {
        fn new(name: &str, owner: &str) -> Fx {
            let d = TmpDir::new(name);
            let root = d.join("root");
            let run = d.join("run");
            fs::create_dir_all(root.join("opt/lib/opkg/info")).unwrap();
            fs::create_dir_all(root.join("opt/etc/firc")).unwrap();
            fs::create_dir_all(root.join("opt/etc/init.d")).unwrap();
            fs::create_dir_all(&run).unwrap();
            fs::write(
                root.join("opt/lib/opkg/info/firc.control"),
                "Package: firc\nVersion: 0.10.0-1\n",
            )
            .unwrap();
            fs::write(root.join("opt/etc/firc/firc.conf"), "config").unwrap();
            fs::write(root.join("opt/etc/firc/groups.yaml"), "groups").unwrap();
            fs::write(root.join("opt/etc/firc/tunnels.yaml"), "tunnels").unwrap();
            let data = d.join("data/firc.json");
            fs::create_dir_all(data.parent().unwrap()).unwrap();
            fs::write(&data, format!("{{\"schema\":1,\"owner\":\"{owner}\"}}")).unwrap();
            let log = d.join("s99.log");
            let env = HashMap::from([
                (ev::CORE_SOCK, d.join("c.sock").to_string_lossy().into_owned()),
                (ev::MODULE_SOCK, d.join("m.sock").to_string_lossy().into_owned()),
                (ev::MODULE_DIR, d.join("mod").to_string_lossy().into_owned()),
                (ev::DATA_FILE, data.to_string_lossy().into_owned()),
                (ev::RUN_DIR, run.to_string_lossy().into_owned()),
                (ev::CORE_VERSION, awgm_proto::VERSION.to_owned()),
            ]);
            Fx { d, root, log, env }
        }

        fn s99(&self, body: &str) {
            script(&self.root.join("opt/etc/init.d/S99firc"), body);
        }

        fn get(&self) -> impl Fn(&str) -> Option<String> + '_ {
            |k| self.env.get(k).cloned()
        }

        fn data(&self) -> PathBuf {
            self.d.join("data/firc.json")
        }

        fn flag(&self) -> bool {
            crate::system::disabled_present(&self.root)
        }
    }

    // B27/B36: владелец-пользователь — хук ничего не трогает, пакет, конфиг и
    // туннели на месте.
    #[tokio::test]
    async fn b27_b36_uninstall_user_owner_does_nothing() {
        let fx = Fx::new("un-user", "user");
        fx.s99(&format!("printf '%s\\n' \"$*\" >> '{}'\nexit 0", fx.log.display()));
        let before = fs::read(fx.data()).unwrap();
        assert_eq!(uninstall_at(&fx.root, fx.get()).await, exit::OK);
        assert_eq!(fs::read(fx.data()).unwrap(), before);
        assert!(!fx.log.exists());
        assert_eq!(fs::read_to_string(fx.root.join("opt/etc/firc/groups.yaml")).unwrap(), "groups");
    }

    // B36/B27: владелец AWGM — метка снята, владелец записан user, S99firc
    // запущен; пакет, конфигурация и туннели сохранены.
    #[tokio::test]
    async fn b36_uninstall_returns_standalone_and_preserves_package_config_tunnels() {
        let fx = Fx::new("un-awgm", "awgm");
        crate::system::set_disabled(&fx.root).unwrap();
        fx.s99(&format!("printf '%s\\n' \"$*\" >> '{}'\nexit 0", fx.log.display()));
        let control = fs::read(fx.root.join("opt/lib/opkg/info/firc.control")).unwrap();
        let conf = fs::read(fx.root.join("opt/etc/firc/firc.conf")).unwrap();
        let tunnels = fs::read(fx.root.join("opt/etc/firc/tunnels.yaml")).unwrap();
        assert_eq!(uninstall_at(&fx.root, fx.get()).await, exit::OK);
        assert!(!fx.flag());
        let data: serde_json::Value = serde_json::from_slice(&fs::read(fx.data()).unwrap()).unwrap();
        assert_eq!(data, serde_json::json!({"schema": 1, "owner": "user"}));
        let log = fs::read_to_string(&fx.log).unwrap();
        assert!(log.lines().any(|l| l.split_whitespace().last() == Some("start")), "{log}");
        assert_eq!(fs::read(fx.root.join("opt/lib/opkg/info/firc.control")).unwrap(), control);
        assert_eq!(fs::read(fx.root.join("opt/etc/firc/firc.conf")).unwrap(), conf);
        assert_eq!(fs::read(fx.root.join("opt/etc/firc/tunnels.yaml")).unwrap(), tunnels);
    }

    // B36/B17: S99firc start не запустился — владелец уже пользователь, причина
    // в последней строке E, URL очищен, конфигурация и пакет целы.
    #[tokio::test]
    async fn b36_uninstall_start_failure_reports_reason_and_keeps_user_owner() {
        let fx = Fx::new("un-start-fail", "awgm");
        crate::system::set_disabled(&fx.root).unwrap();
        fx.s99("echo 'start boom http://secret.example/x' >&2\nexit 255");
        awgm_proto::log::take_lines();
        assert_eq!(uninstall_at(&fx.root, fx.get()).await, 1);
        assert!(!fx.flag());
        let data: serde_json::Value = serde_json::from_slice(&fs::read(fx.data()).unwrap()).unwrap();
        assert_eq!(data["owner"], "user");
        let logs = awgm_proto::log::take_lines().join("\n");
        assert!(logs.contains("start boom [url]"), "{logs}");
        assert!(!logs.contains("secret.example"), "{logs}");
        assert_eq!(fs::read_to_string(fx.root.join("opt/etc/firc/groups.yaml")).unwrap(), "groups");
        assert!(fx.root.join("opt/lib/opkg/info/firc.control").exists());
    }

    // B36/B27: пакета нет — владелец записан user, метка снята, S99firc не
    // зовётся (запускать нечего), конфигурация не тронута.
    #[tokio::test]
    async fn b36_uninstall_absent_package_skips_standalone_start() {
        let fx = Fx::new("un-absent", "awgm");
        crate::system::set_disabled(&fx.root).unwrap();
        fs::remove_file(fx.root.join("opt/lib/opkg/info/firc.control")).unwrap();
        fx.s99(&format!("printf '%s\\n' \"$*\" >> '{}'\nexit 0", fx.log.display()));
        assert_eq!(uninstall_at(&fx.root, fx.get()).await, exit::OK);
        assert!(!fx.flag());
        let data: serde_json::Value = serde_json::from_slice(&fs::read(fx.data()).unwrap()).unwrap();
        assert_eq!(data["owner"], "user");
        assert!(!fx.log.exists());
        assert_eq!(fs::read_to_string(fx.root.join("opt/etc/firc/firc.conf")).unwrap(), "config");
    }

    // B13/B36: ошибка записи владельца возвращает метку и оставляет владельца
    // AWGM; хук завершается ошибкой с текстом E.
    #[tokio::test]
    async fn b13_uninstall_store_failure_restores_flag_and_reports() {
        let fx = Fx::new("un-store-fail", "awgm");
        crate::system::set_disabled(&fx.root).unwrap();
        fx.s99(&format!("printf '%s\\n' \"$*\" >> '{}'\nexit 0", fx.log.display()));
        let part = fx.data().with_file_name("firc.json.part");
        fs::create_dir_all(part.join("block")).unwrap();
        awgm_proto::log::take_lines();
        assert_eq!(uninstall_at(&fx.root, fx.get()).await, 1);
        assert!(fx.flag(), "метка возвращена владельцу AWGM");
        let data: serde_json::Value = serde_json::from_slice(&fs::read(fx.data()).unwrap()).unwrap();
        assert_eq!(data["owner"], "awgm");
        assert!(!fx.log.exists());
        let logs = awgm_proto::log::take_lines().join("\n");
        assert!(logs.starts_with("E "), "{logs}");
    }

    // B13: битый файл данных — 78, файл не тронут, S99firc не зовётся.
    #[tokio::test]
    async fn b13_uninstall_corrupt_data_exits_78_untouched() {
        let fx = Fx::new("un-corrupt", "user");
        fs::write(fx.data(), "чужое").unwrap();
        fx.s99(&format!("printf '%s\\n' \"$*\" >> '{}'\nexit 0", fx.log.display()));
        awgm_proto::log::take_lines();
        assert_eq!(uninstall_at(&fx.root, fx.get()).await, exit::CONFIG);
        assert_eq!(fs::read(fx.data()).unwrap(), "чужое".as_bytes());
        assert!(!fx.log.exists());
        assert!(awgm_proto::log::take_lines().iter().any(|l| l.starts_with("E ")));
    }

    // B36: сбой снятия метки — владелец остаётся AWGM, хук возвращает ошибку.
    #[tokio::test]
    async fn b36_uninstall_flag_removal_failure_keeps_owner_and_fails() {
        let fx = Fx::new("un-flag-fail", "awgm");
        let firc_dir = fx.root.join("opt/etc/firc");
        fs::remove_dir_all(&firc_dir).unwrap();
        fs::write(&firc_dir, "blocker").unwrap();
        awgm_proto::log::take_lines();
        assert_eq!(uninstall_at(&fx.root, fx.get()).await, 1);
        let data: serde_json::Value = serde_json::from_slice(&fs::read(fx.data()).unwrap()).unwrap();
        assert_eq!(data["owner"], "awgm");
        assert!(awgm_proto::log::take_lines().iter().any(|l| l.starts_with("E ")));
    }
}
