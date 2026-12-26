use super::*;
use std::collections::BTreeMap;
use std::fs;
use std::fs::File;
use std::process::Command;
use std::time::Duration;

use awgm_devkit::TmpDir;
use awgm_proto::fetch::{FileRequest, exit};

use crate::ipk::MAX_IPK;
use crate::pkgfeed::MAX_LIST;
use crate::pkgtest::{gz, ipk_bytes, record as entry};
use std::io::Read;
use std::os::unix::process::CommandExt;
use std::process::Stdio;
use std::thread;

use crate::command::OUTPUT_MAX;
use crate::oplock::OpStatus;

const VERSION: &str = "0.10.0-1";
const FILENAME: &str = "firc_0.10.0-1_entware_mipsel-3.4_kn.ipk";
const SHA: &str = "504c14e2053fbc2d52e27511ea4b7cf0a12d184cd94039612f5383cd3a06224e";
const URL: &str = "https://repo.hoaxisr.ru/mipsel-k3.4/firc_0.10.0-1_entware_mipsel-3.4_kn.ipk";
/// Так конфигурация opkg выглядит на роутере: установщик Entware и `scripts/install.sh`.
const ENTWARE_CONF: &str = "src/gz entware http://bin.entware.net/mipselsf-k3.4\ndest root /\nlists_dir ext /opt/var/opkg-lists\narch all 100\narch mipsel-3.4 160\n";
const OUR_CONF: &str = "src/gz hoaxisr http://repo.hoaxisr.ru/mipsel-k3.4\n";
const OTHER: &str = "Package: zlib\nVersion: 1.3.1-1\nFilename: zlib_1.3.1-1_mipsel-3.4.ipk\nSize: 10\nSHA256sum: 00\nDescription: Zlib \u{2014} library\n\n";

/// Команды opkg до загрузки и установка целиком.
const LOOKUP: [&str; 2] = ["opkg update", "opkg info firc"];

/// Роутер в каталоге: корень `root`, поддельные `opkg` и `awgm-fetch` и что они делают —
/// `<шаг>.sh`. Запись фида, `opkg info` и ipk согласованы, всё проходит.
struct Fx {
    d: TmpDir,
    lock: Arc<OpLock>,
}

impl Fx {
    fn new(name: &str) -> Self {
        let fx = Self { d: TmpDir::new(name), lock: Arc::default() };
        let opkg = r#"case "$1" in update|info|install|remove) . "$D/$1.sh" ;; *) exit 90 ;; esac"#;
        let fetch = "req=$(cat)\nprintf '%s\\n' \"$req\" >> \"$D/requests\"\nout=${req##*\\\"out\\\":\\\"}\nout=${out%%\\\"*}\n. \"$D/fetch.sh\"";
        for (name, body) in [("opkg", opkg), ("awgm-fetch", fetch)] {
            let src = fx.write(
                &format!("{name}.src"),
                format!("#!/bin/sh\nD='{}'\nprintf '%s\\n' \"{name} $*\" >> \"$D/calls\"\n{body}\n", fx.d.display()),
            );
            // Исполняемый файл пишет `install`, не этот процесс: копия нашего дескриптора записи
            // в чужом `fork` параллельного теста дала бы ETXTBSY при запуске.
            let status = Command::new("install").arg("-m755").arg(&src).arg(fx.d.join(name)).status();
            assert!(status.unwrap().success());
        }
        fx.hook("update", "echo Updated list of available packages");
        fx.hook("info", "cat \"$D/info\"");
        fx.hook("install", &fx.installs(VERSION));
        fx.hook("remove", &fx.removes());
        fx.hook("fetch", "cp \"$D/source.ipk\" \"$out\"");
        fx.write("source.ipk", ipk_bytes(VERSION));
        fx.write("root/opt/etc/opkg.conf", ENTWARE_CONF);
        fx.write("root/opt/etc/opkg/awg_manager.conf", OUR_CONF);
        fx.list("entware", OTHER);
        fx.publish(&entry(VERSION, FILENAME, SHA, 2244868));
        fx
    }

    fn write(&self, name: &str, body: impl AsRef<[u8]>) -> PathBuf {
        let path = self.d.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, body).unwrap();
        path
    }

    fn hook(&self, step: &str, body: &str) {
        self.write(&format!("{step}.sh"), body);
    }

    /// Сжатый список фида, как его оставляет `opkg update`.
    fn list(&self, feed: &str, text: &str) {
        self.write(&format!("root/opt/var/opkg-lists/{feed}"), gz(text.as_bytes()));
    }

    /// Запись — и в нашем фиде, и в `opkg info`.
    fn publish(&self, entry: &str) {
        self.list("hoaxisr", &format!("{OTHER}{entry}"));
        self.write("info", entry);
    }

    fn install_control(&self, version: &str) {
        self.write("root/opt/lib/opkg/info/firc.control", format!("Package: firc\nVersion: {version}\n"));
    }

    /// Скрипт удачного `opkg install`.
    fn installs(&self, version: &str) -> String {
        format!("[ -s \"$2\" ] || exit 91\nI=\"$D/root/opt/lib/opkg/info\"; mkdir -p \"$I\"; printf 'Package: firc\\nVersion: {version}\\n' > \"$I/firc.control\"")
    }

    /// Скрипт удачного `opkg remove`.
    fn removes(&self) -> String {
        "rm -f \"$D/root/opt/lib/opkg/info/firc.control\"".to_owned()
    }

    fn ops(&self) -> PackageOps {
        ops_at(&self.d, self.lock.clone())
    }

    fn install(&self) -> Result<(), PackageOpError> {
        install(&self.ops())
    }

    fn ipk(&self) -> PathBuf {
        self.d.join("ipk/firc.ipk")
    }

    fn calls(&self) -> Vec<String> {
        fs::read_to_string(self.d.join("calls")).unwrap_or_default().lines().map(str::to_owned).collect()
    }

    fn requests(&self) -> Vec<FileRequest> {
        let text = fs::read_to_string(self.d.join("requests")).unwrap_or_default();
        text.lines().map(|line| serde_json::from_str(line).unwrap()).collect()
    }

    /// Что осталось в каталоге ipk.
    fn left(&self) -> Vec<String> {
        match fs::read_dir(self.d.join("ipk")) {
            Ok(dir) => dir.map(|e| e.unwrap().file_name().into_string().unwrap()).collect(),
            Err(_) => Vec::new(),
        }
    }

    /// Все команды удачной операции.
    fn whole(&self) -> Vec<String> {
        let install = format!("opkg install {}", self.ipk().display());
        LOOKUP.into_iter().chain(["awgm-fetch file", &install]).map(str::to_owned).collect()
    }
}

/// Операция целиком: замок отпущен сразу после установки.
fn install(ops: &PackageOps) -> Result<(), PackageOpError> {
    let (result, guard) = ops.prepare_install()?.install();
    drop(guard);
    result
}

fn ops_at(d: &Path, lock: Arc<OpLock>) -> PackageOps {
    PackageOps::new(d.join("root"), d.join("ipk"), d.join("opkg"), Some(d.join("awgm-fetch")), lock)
}

/// FIFO, открытый с обеих сторон: чтение кончается, когда закрыты все пишущие, — вечно ждать
/// того, кто не придёт, нельзя. Скрипт открывает свой конец до того, как подать знак: без
/// второй стороны открытие FIFO ждёт само.
fn fifo(path: &Path) -> (File, File) {
    assert!(Command::new("mkfifo").arg(path).status().unwrap().success());
    let both = File::options().read(true).write(true).open(path).unwrap();
    let read = File::open(path).unwrap();
    let write = File::options().write(true).open(path).unwrap();
    drop(both);
    (read, write)
}

fn rest(mut read: File) -> String {
    let mut text = String::new();
    read.read_to_string(&mut text).unwrap();
    text
}

// B31, Q6: до установки — update, info и загрузка по одному разу; установка — только вторым
// шагом. Запрос загрузчику: HTTPS, сумма и размер из записи, предел.
#[test]
fn b31_two_steps_run_each_command_once() {
    for upgrade in [false, true] {
        let fx = Fx::new("steps");
        let ops = fx.ops();
        let action = if upgrade { Action::Upgrade } else { Action::Install };
        let ready = if upgrade {
            fx.install_control("0.9.1-1");
            ops.prepare_upgrade()
        } else {
            ops.prepare_install()
        };
        let ready = ready.unwrap();
        assert_eq!(fx.calls(), fx.whole()[..3]);
        assert_eq!(fx.left(), ["firc.ipk"]);
        let going = OpStatus { busy: true, action: Some(action), error: None };
        assert_eq!(fx.lock.status(), going);
        let (result, guard) = ready.install();
        result.unwrap();
        assert_eq!((fx.left(), fx.lock.status()), (vec![], going));
        drop(guard);
        assert_eq!(fx.calls(), fx.whole());
        assert_eq!(
            fx.requests(),
            [FileRequest {
                url: URL.into(),
                out: fx.ipk(),
                max: 8 << 20,
                sha256: Some(SHA.into()),
                size: Some(2244868),
                headers: BTreeMap::new(),
                interface: None,
                dns: None,
            }]
        );
        assert!(fx.left().is_empty());
        assert_eq!(fx.lock.status(), OpStatus::default());
    }
}

// B31, Q6: запись берётся после update; большой вывод info разбирается целиком.
#[test]
fn b31_record_is_read_after_update() {
    let fx = Fx::new("stale");
    let fresh = entry(VERSION, FILENAME, SHA, 5);
    fx.list("fresh", &fresh);
    fx.write("fresh-info", format!("{}{fresh}", OTHER.repeat(60)));
    assert!(OTHER.len() * 60 > OUTPUT_MAX);
    fx.publish(&entry("0.10.0-0", "firc_old.ipk", SHA, 5));
    fx.hook("update", "L=\"$D/root/opt/var/opkg-lists\"; mv \"$L/fresh\" \"$L/hoaxisr\"; mv \"$D/fresh-info\" \"$D/info\"");
    fx.install().unwrap();
    assert_eq!(fx.requests()[0].url, URL);
}

// B31: фид — тот, чей список содержит запись с тем же именем, версией, файлом и суммой;
// сжаты только списки `src/gz`.
#[test]
fn b31_feed_is_found_by_whole_record() {
    let ours = entry(VERSION, FILENAME, SHA, 2244868);
    for (name, near) in [
        ("package", ours.replace("Package: firc\n", "Package: tunvless\n")),
        ("version", ours.replace("Version: 0.10.0-1\n", "Version: 0.10.0-2\n")),
        ("file", ours.replace(FILENAME, "firc_other.ipk")),
        ("sum", ours.replace(SHA, &"0".repeat(64))),
        // Поля двух соседних записей не складываются в одну.
        ("split", ours.replace("Filename:", "\nFilename:")),
    ] {
        let fx = Fx::new(name);
        fx.list("entware", &format!("{near}{OTHER}"));
        fx.install().unwrap();
        assert_eq!(fx.requests()[0].url, URL, "{name}");
    }

    let fx = Fx::new("plain");
    fx.write("root/opt/etc/opkg/awg_manager.conf", "src hoaxisr http://repo.hoaxisr.ru/mipsel-k3.4/\n");
    fx.write("root/opt/var/opkg-lists/hoaxisr", ours.replace('\n', "\r\n").replace(SHA, &SHA.to_uppercase()));
    fx.install().unwrap();
    assert_eq!(fx.requests()[0].url, URL);
}

// B31: записи нет ни в одном списке — отказ без загрузки; непрочитанные списки — в тексте.
// Нечитаемый список не мешает, если запись нашлась в другом.
#[test]
fn b31_unlisted_record_is_refused_with_read_errors() {
    let refused = |fx: &Fx| {
        let e = fx.install().unwrap_err();
        assert!(matches!(e, PackageOpError::Refused(_)), "{e}");
        assert_eq!(fx.calls(), LOOKUP);
        e.to_string()
    };
    let fx = Fx::new("unlisted");
    fx.list("hoaxisr", OTHER);
    let e = refused(&fx);
    assert!(e.contains("0.10.0-1 нет в списках") && !e.contains("не прочитан"), "{e}");

    let fx = Fx::new("unread");
    fs::remove_file(fx.d.join("root/opt/var/opkg-lists/entware")).unwrap();
    // Список `src/gz` лежит несжатым.
    fx.write("root/opt/var/opkg-lists/hoaxisr", entry(VERSION, FILENAME, SHA, 2244868));
    let e = refused(&fx);
    assert!(e.contains("фида entware не прочитан: ") && e.contains("фида hoaxisr не прочитан: "), "{e}");

    let fx = Fx::new("no-feeds");
    fs::remove_dir_all(fx.d.join("root/opt/etc")).unwrap();
    refused(&fx);

    let fx = Fx::new("one-unread");
    fx.write("root/opt/var/opkg-lists/entware", "не gzip");
    fx.install().unwrap();
    assert_eq!(fx.requests()[0].url, URL);
}

// B31: у распакованного списка есть предел.
#[test]
fn b31_unpacked_list_is_bounded() {
    let fx = Fx::new("bomb");
    fx.write("root/opt/var/opkg-lists/hoaxisr", [gz(&vec![b' '; MAX_LIST as usize]), gz(entry(VERSION, FILENAME, SHA, 2244868).as_bytes())].concat());
    let e = fx.install().unwrap_err().to_string();
    assert!(e.contains("фида hoaxisr не прочитан: распакованный больше"), "{e}");
}

// B31: http:// фида — это https:// загрузки; прочие схемы — отказ до загрузки.
#[test]
fn b31_feed_scheme() {
    for (base, url) in [
        ("https://repo.hoaxisr.ru/mipsel-k3.4/", Some(URL)),
        ("http://repo.hoaxisr.ru/mipsel-k3.4", Some(URL)),
        ("ftp://repo.hoaxisr.ru/mipsel-k3.4", None),
        ("file:///opt/feed", None),
    ] {
        let fx = Fx::new("scheme");
        fx.write("root/opt/etc/opkg/awg_manager.conf", format!("src/gz hoaxisr {base}\n"));
        let r = fx.install();
        assert_eq!(fx.requests().first().map(|r| r.url.as_str()), url, "{base}");
        assert_eq!(r.is_ok(), url.is_some(), "{base}");
        if let Err(e) = r {
            assert!(e.to_string().contains("адрес фида hoaxisr — не http и не https"), "{e}");
        }
    }
}

// B31, B34: негодная запись — отказ с причиной до загрузки.
#[test]
fn b31_bad_record_is_refused_before_download() {
    let good = entry(VERSION, FILENAME, SHA, MAX_IPK);
    for (entry, why) in [
        (entry(VERSION, "../firc_1.ipk", SHA, 5), "недопустимое имя файла"),
        (entry(VERSION, "firc_1.txt", SHA, 5), "недопустимое имя файла"),
        (entry(VERSION, "firc2_1_all.ipk", SHA, 5), "недопустимое имя файла"),
        (entry("", FILENAME, SHA, 5), "версия пакета пуста"),
        (entry(VERSION, FILENAME, "abc", 5), "SHA256sum пакета — не 64"),
        (entry(VERSION, FILENAME, SHA, MAX_IPK + 1), "больше предела"),
        (good.replace("SHA256sum", "MD5Sum"), "нет SHA256sum"),
        (good.replace("Size: ", "Size: x"), "не является числом"),
        (good.replace("Package: firc\n", "Package: firc2\n"), "нет пакета firc"),
    ] {
        let fx = Fx::new("record");
        fx.publish(&entry);
        let e = fx.install().unwrap_err().to_string();
        assert!(e.contains(why), "{e}, а не {why}");
        assert_eq!(fx.calls(), LOOKUP, "{why}");
    }
    // Размер ровно в предел — годен; размера нет — предел держит загрузчик.
    for (entry, size) in [(good.clone(), Some(MAX_IPK)), (good.replace("Size", "Installed-Size"), None)] {
        let fx = Fx::new("size");
        fx.publish(&entry);
        fx.install().unwrap();
        assert_eq!((fx.requests()[0].size, fx.requests()[0].max), (size, MAX_IPK));
    }
}

// B31, B33: негодное состояние пакета и неизвестный загрузчик — отказ до команд; негодная
// версия в фиде — после update и info, до загрузки.
#[test]
fn b31_state_and_version_refusals() {
    let state = |version: Option<&str>, binary: bool, upgrade: bool, why: &str| {
        let fx = Fx::new("state");
        if let Some(version) = version {
            fx.install_control(version);
        }
        if binary {
            fx.write("root/opt/sbin/fircd", "x");
        }
        let ops = fx.ops();
        let e = if upgrade { ops.prepare_upgrade() } else { ops.prepare_install() }.unwrap_err().to_string();
        assert!(e.contains(why), "{e}, а не {why}");
        assert!(fx.calls().is_empty(), "{why}: {:?}", fx.calls());
        assert_eq!(fx.lock.status(), OpStatus { error: Some(e), ..OpStatus::default() });
    };
    state(Some(VERSION), false, false, "уже установлен");
    state(Some("0.9.1-1"), false, false, "уже присутствует");
    state(None, true, false, "уже присутствует");
    state(None, false, true, "не установлен");
    state(None, true, true, "без пакета");
    state(Some(""), false, true, "версия установленного пакета firc не определена");

    let fx = Fx::new("no-fetch");
    let ops = PackageOps::new(fx.d.join("root"), fx.d.join("ipk"), fx.d.join("opkg"), None, fx.lock.clone());
    let e = ops.prepare_install().unwrap_err().to_string();
    assert!(e.contains("AWGM_FETCH") && fx.calls().is_empty(), "{e}");

    for (installed, offered, why) in [
        (None, "0.9.3-1", "ниже минимальной 0.10.0"),
        (Some("0.9.1-1"), "0.9.3-1", "ниже минимальной 0.10.0"),
        (Some(VERSION), VERSION, "не новее установленной"),
        (Some("0.10.1-1"), VERSION, "не новее установленной"),
    ] {
        let fx = Fx::new("version");
        fx.publish(&entry(offered, FILENAME, SHA, 5));
        let ops = fx.ops();
        let r = match installed {
            Some(version) => {
                fx.install_control(version);
                ops.prepare_upgrade()
            }
            None => ops.prepare_install(),
        };
        let e = r.unwrap_err().to_string();
        assert!(e.contains(why), "{e}, а не {why}");
        assert_eq!(fx.calls(), LOOKUP);
    }
}

// B31: неудачный update операцию не срывает; его вывод — в следующем отказе этой операции,
// на каком бы шаге тот ни был, и только в нём.
#[test]
fn b31_update_failure_goes_on_and_explains_next_refusal() {
    const DEAD: &str = "echo 'Failed to download http://dead.example/x?token=1, wget returned 4' >&2; exit 1";
    let fx = Fx::new("update");
    fx.hook("update", DEAD);
    fx.install().unwrap();
    assert_eq!((fx.calls(), fx.lock.status()), (fx.whole(), OpStatus::default()));

    for step in ["info", "fetch", "install"] {
        let fx = Fx::new(step);
        fx.hook("update", DEAD);
        fx.hook(step, "echo причина >&2; exit 1");
        let e = fx.install().unwrap_err().to_string();
        assert!(e.contains("причина; до этого не удался opkg update: Failed to download [url] wget returned 4"), "{e}");
        assert_eq!(fx.lock.status().error, Some(e));
        // Следующая операция с удачным update прежний вывод не поминает.
        fx.hook("update", ":");
        let e = fx.install().unwrap_err().to_string();
        assert!(e.ends_with("причина"), "{e}");
    }

    // Молчаливый отказ — хотя бы код. Не запустить opkg совсем — отказ сразу.
    let fx = Fx::new("silent");
    fx.hook("update", "exit 3");
    fx.hook("info", "exit 4");
    let e = fx.install().unwrap_err();
    assert_eq!(e, PackageOpError::Info("код 4; до этого не удался opkg update: код 3".into()));
    fs::remove_file(fx.d.join("opkg")).unwrap();
    assert!(matches!(fx.install(), Err(PackageOpError::Update(_))));
}

// B31: коды загрузчика различимы, его stderr — в тексте, ход из stdout — нет. Недокачанное
// остаётся для докачки, готового ipk нет, установки нет.
#[test]
fn b31_fetch_refusals() {
    for (code, what) in [
        (exit::USAGE, "запрос отклонён (код 2)"),
        (exit::DOWNLOAD, "загрузка не удалась (код 10)"),
        (exit::HASH, "файл не тот, что записан в фиде (код 11)"),
        (exit::NO_SPACE, "нет места (код 13)"),
        (exit::TLS, "сертификат узла не принят (код 14)"),
        (1, "сбой загрузчика (код 1)"),
    ] {
        let fx = Fx::new("fetch");
        let part = format!("firc.ipk.{}.part", &SHA[..16]);
        fx.hook("fetch", &format!("echo download 5 9; echo x > \"${{out%/*}}/{part}\"; echo x > \"$out\"; echo 'repo.hoaxisr.ru: причина' >&2; exit {code}"));
        let e = fx.install().unwrap_err();
        assert_eq!(e, PackageOpError::Fetch(format!("{what}: repo.hoaxisr.ru: причина")));
        assert_eq!((fx.calls(), fx.left()), (fx.whole()[..3].to_vec(), vec![part]));
    }
    let fx = Fx::new("mute");
    fx.hook("fetch", "echo download 5 9; kill -KILL $$");
    assert_eq!(fx.install(), Err(PackageOpError::Fetch("сбой загрузчика (сигнал 9)".into())));
}

// B31, B34: версия внутри ipk сверяется до установки.
#[test]
fn b31_version_inside_ipk_is_checked() {
    for (ipk, why) in [
        (ipk_bytes("0.10.1-1"), "версия в ipk 0.10.1-1, ожидалась 0.10.0-1"),
        (b"not an ipk".to_vec(), "пакет не разобран"),
    ] {
        let fx = Fx::new("inside");
        fx.write("source.ipk", ipk);
        let e = fx.install().unwrap_err();
        assert!(matches!(e, PackageOpError::Verify(_)) && e.to_string().contains(why), "{e}");
        assert_eq!((fx.calls(), fx.left()), (fx.whole()[..3].to_vec(), vec![]));
    }
}

// B31: после install верен только `ready` ожидаемой версии. Код 0 без установки — отказ с
// выводом opkg: другой причины нет нигде.
#[test]
fn b31_install_outcome() {
    let fx = Fx::new("outcome");
    let missing = "echo Installing firc; echo ' * satisfy_dependencies_for: cannot find socat' >&2";
    for (body, why) in [
        (missing.to_owned(), "не установлен"),
        (format!("{}; {missing}", fx.installs("0.8.0")), "не поддерживается: версия firc 0.8.0"),
        (format!("{}; {missing}", fx.installs("0.10.2-1")), "версия 0.10.2-1, ожидалась 0.10.0-1"),
    ] {
        let fx = Fx::new("outcome");
        fx.hook("install", &body);
        let e = fx.install().unwrap_err();
        let text = e.to_string();
        assert!(matches!(e, PackageOpError::State(_)) && text.contains(why), "{text}");
        assert!(text.ends_with("; вывод opkg: * satisfy_dependencies_for: cannot find socat"), "{text}");
        assert_eq!((fx.calls(), fx.left()), (fx.whole(), vec![]));
        assert_eq!(fx.lock.status(), OpStatus { error: Some(text), ..OpStatus::default() });
    }
    let fx = Fx::new("mute");
    fx.hook("install", ":");
    assert!(fx.install().unwrap_err().to_string().ends_with("не установлен"));
}

// B31, B17: в тексте — конец вывода, stderr важнее stdout, ссылок нет.
#[test]
fn b31_diagnostics_keep_tail_and_stderr_priority() {
    let fx = Fx::new("diag");
    fx.hook("install", "i=1; while [ $i -le 200 ]; do echo \"stdout line $i\"; echo \"stderr line $i\" >&2; i=$((i+1)); done; echo 'final (https://h/x?key=1) cause' >&2; exit 1");
    let e = fx.install().unwrap_err().to_string();
    assert!(e.ends_with("stderr line 200\nfinal ([url]) cause"), "{e}");
    assert!(!e.contains("stderr line 1\n") && !e.contains("stdout"), "{e}");
    assert!(e.len() <= "opkg install: ".len() + OUTPUT_MAX, "{}", e.len());
    fx.hook("install", "echo причина; exit 1");
    assert_eq!(fx.install(), Err(PackageOpError::Install("причина".into())));
}

// B31: срок команды вышел — снята вся её группа, ответ — отказ, замок свободен.
#[test]
fn b31_overdue_command_is_killed_with_descendants() {
    thread::scope(|scope| {
        for step in ["update", "info", "fetch", "install"] {
            scope.spawn(move || {
                let fx = Fx::new(step);
                let (seen, ours) = fifo(&fx.d.join("seen"));
                fx.hook(step, "echo шум >&2; ( printf x; sleep 30; printf late ) > \"$D/seen\" & wait");
                let mut ops = fx.ops();
                let limits = if step == "fetch" { &mut ops.fetch_limits } else { &mut ops.opkg_limits };
                limits.bound = Duration::from_secs(10);
                let e = install(&ops).unwrap_err().to_string();
                assert!(e.ends_with(": не закончилась за 10 с, снята: шум"), "{step}: {e}");
                drop(ours);
                // Чтение кончается, когда пишущих нет: живой потомок дописал бы `late`.
                let seen = rest(seen);
                assert!(!seen.contains("late"), "{step}: потомок пережил срок");
                assert_eq!(fx.lock.status(), OpStatus { error: Some(e), ..OpStatus::default() });
                assert!(fx.lock.begin(Action::Install).is_some(), "{step}");
            });
        }
    });
    assert_eq!((OPKG_LIMITS.bound, FETCH_LIMITS.bound), (Duration::from_secs(600), Duration::from_secs(600)));
}

// B31: `opkg` по сроку получает SIGINT и дописывает базу — и тогда, когда сам модуль запущен с
// игнорированием SIGINT. Не послушался — снят SIGKILL после второго срока.
#[test]
fn b31_overdue_opkg_is_interrupted_first() {
    // SAFETY: системный вызов без указателей. Наследуют это только дочерние процессы тестов, и
    // каждый, кому SIGINT важен, запущен здесь.
    unsafe { libc::signal(libc::SIGINT, libc::SIG_IGN) };
    let fx = Fx::new("interrupt");
    fx.hook("install", "trap 'echo база > \"$D/base\"; exit 130' INT; i=0; while [ $i -lt 30 ]; do sleep 1; i=$((i+1)); done");
    let mut ops = fx.ops();
    ops.opkg_limits.bound = Duration::from_secs(10);
    assert_eq!(install(&ops), Err(PackageOpError::Install("не закончилась за 10 с, снята".into())));
    assert_eq!(fs::read_to_string(fx.d.join("base")).unwrap(), "база\n");

    fx.hook("install", "trap 'echo INT >> \"$D/ints\"' INT; i=0; while [ $i -lt 30 ]; do sleep 1; i=$((i+1)); done; echo late >> \"$D/ints\"");
    ops.opkg_limits.grace = Some(Duration::from_secs(5));
    assert_eq!(install(&ops), Err(PackageOpError::Install("не закончилась за 10 с, снята".into())));
    assert_eq!(fs::read_to_string(fx.d.join("ints")).unwrap(), "INT\n");
    assert_eq!(OPKG_LIMITS.grace, Some(Duration::from_secs(60)));
}

// B31: загрузчика по сроку снимает сразу SIGKILL; ход загрузки в текст отказа не идёт.
#[test]
fn b31_overdue_fetch_is_killed_without_progress_in_text() {
    let fx = Fx::new("slow");
    fx.hook("fetch", "trap 'echo INT > \"$D/ints\"' INT; echo download 5 9; i=0; while [ $i -lt 30 ]; do sleep 1; i=$((i+1)); done");
    let mut ops = fx.ops();
    ops.fetch_limits.bound = Duration::from_secs(10);
    assert_eq!(install(&ops), Err(PackageOpError::Fetch("не закончилась за 10 с, снята".into())));
    assert!(!fx.d.join("ints").exists());
}

// B31: каталог списков — из `lists_dir` в любом из двух видов, без него — умолчание opkg.
#[test]
fn b31_lists_dir_is_taken_from_config() {
    for (line, dir) in [
        ("lists_dir ext /opt/lists", "opt/lists"),
        ("option lists_dir /opt/lists", "opt/lists"),
        ("option overlay_root /opt/lists", "opt/var/opkg-lists"),
    ] {
        let fx = Fx::new("lists");
        fx.write("root/opt/etc/opkg.conf", format!("dest root /\n{line}\n"));
        let lists = fx.d.join("root/opt/var/opkg-lists");
        let to = fx.d.join("root").join(dir);
        fs::rename(&lists, fx.d.join("moved")).unwrap();
        fs::rename(fx.d.join("moved"), to).unwrap();
        assert_eq!(fx.install(), Ok(()), "{line}");
        assert_eq!(fx.requests()[0].url, URL, "{line}");
    }
}

// B31: из каталога opkg читаются только `*.conf` — как это делает opkg; байты не в UTF-8 в них
// не мешают.
#[test]
fn b31_only_conf_files_are_read_and_any_bytes_are_fine() {
    let fx = Fx::new("conf");
    fx.write("root/opt/etc/opkg/zz.conf.bak", "lists_dir ext /opt/nowhere\n");
    fx.write("root/opt/etc/opkg/awg_manager.conf", [b"# \xcf\xf0\xe8\xe2\xe5\xf2\n", OUR_CONF.as_bytes()].concat());
    fx.install().unwrap();
    assert_eq!(fx.requests()[0].url, URL);
}

// B31: каталог ipk создаёт слой, доступ к нему — только владельцу.
#[test]
fn b31_ipk_dir_is_private() {
    use std::os::unix::fs::PermissionsExt;
    let fx = Fx::new("private");
    fx.install().unwrap();
    assert_eq!(fs::metadata(fx.d.join("ipk")).unwrap().permissions().mode() & 0o777, 0o700);
}

// B31: модуль со всей группой убит посреди `opkg install` — opkg пишет вывод дальше и
// доделывает установку. Модулем служит этот же тест в отдельном процессе.
#[test]
fn b31_opkg_outlives_module() {
    const DIR: &str = "AWGM_FIRC_TEST_MODULE";
    if let Some(d) = std::env::var_os(DIR) {
        let _ = install(&ops_at(Path::new(&d), Arc::default()));
        return;
    }
    let fx = Fx::new("outlives");
    let (mut seen, ours) = fifo(&fx.d.join("seen"));
    let (_, release) = fifo(&fx.d.join("release"));
    fx.hook("install", &format!("exec 3> \"$D/seen\" 4< \"$D/release\"; printf x >&3; cat <&4; echo out; echo err >&2; {}; printf done >&3", fx.installs(VERSION)));
    // Пишущий конец — у модуля (stdin): кончится раньше времени — чтение вернёт конец файла.
    let mut module = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "pkgops::tests::b31_opkg_outlives_module"])
        .env(DIR, &*fx.d)
        .process_group(0)
        .stdin(ours)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut entered = [0];
    let n = seen.read(&mut entered).unwrap();
    // SAFETY: системный вызов без указателей; процесс ещё не подобран.
    unsafe { libc::kill(-(module.id() as libc::pid_t), libc::SIGKILL) };
    module.wait().unwrap();
    drop(release);
    assert_eq!((n, rest(seen).as_str()), (1, "done"));
    assert!(matches!(detect(&fx.d.join("root"), MINIMUM_VERSION), Ok(PackageInfo::Ready { .. })));
}

// B33: пока операция идёт — и между её шагами — вторая получает `Busy` без команд и не меняет
// состояние первой; оно читается, не дожидаясь команды.
#[test]
fn b33_parallel_operation_is_busy_without_side_effects() {
    let fx = Fx::new("parallel");
    let (mut seen, ours) = fifo(&fx.d.join("seen"));
    let (_, release) = fifo(&fx.d.join("release"));
    // Ждёт только первая загрузка: дойди до неё вторая операция, тест упадёт, а не зависнет.
    fx.hook("fetch", "[ $(wc -l < \"$D/requests\") = 1 ] || exit 9; exec 4< \"$D/release\"; printf x > \"$D/seen\"; cat <&4; cp \"$D/source.ipk\" \"$out\"");
    let ops = fx.ops();
    let busy = |calls: usize| {
        let going = OpStatus { busy: true, action: Some(Action::Install), error: None };
        assert_eq!(fx.lock.status(), going);
        assert_eq!(ops.prepare_install().unwrap_err(), PackageOpError::Busy);
        assert_eq!(ops.prepare_upgrade().unwrap_err(), PackageOpError::Busy);
        assert!(fx.lock.begin(Action::Upgrade).is_none());
        assert_eq!((fx.calls().len(), fx.lock.status()), (calls, going));
    };
    thread::scope(|scope| {
        let op = scope.spawn(|| {
            // Пишущий конец — у операции: кончилась, не дойдя до загрузки, — чтение вернёт 0.
            let _ours = ours;
            ops.prepare_install()
        });
        let release = release;
        if seen.read(&mut [0]).unwrap() == 0 {
            panic!("операция кончилась до загрузки: {:?}", op.join());
        }
        busy(3);
        drop(release);
        let ready = op.join().unwrap().unwrap();
        busy(3);
        let (result, guard) = ready.install();
        result.unwrap();
        busy(4);
        drop(guard);
    });
    assert_eq!(fx.lock.status(), OpStatus::default());
}

// B33, B31: отказ установки замка не отпускает — `fircd` ещё не восстановлен; ошибка видна с
// концом операции.
#[test]
fn b33_lock_outlives_failed_install() {
    let fx = Fx::new("held");
    fx.hook("install", "exit 1");
    let ops = fx.ops();
    let (result, guard) = ops.prepare_install().unwrap().install();
    assert_eq!(result, Err(PackageOpError::Install("код 1".into())));
    assert_eq!(ops.prepare_upgrade().unwrap_err(), PackageOpError::Busy);
    assert!(fx.lock.begin(Action::Install).is_none() && fx.lock.status().busy);
    drop(guard);
    assert_eq!(fx.lock.status(), OpStatus { error: Some("opkg install: код 1".into()), ..OpStatus::default() });
}

// B33: брошенная подготовка удаляет ipk и освобождает замок, установки нет.
#[test]
fn b33_dropped_preparation_frees_lock_and_file() {
    let fx = Fx::new("dropped");
    let ops = fx.ops();
    let ready = ops.prepare_install().unwrap();
    assert_eq!((fx.left(), fx.lock.status().busy), (vec!["firc.ipk".to_owned()], true));
    drop(ready);
    assert_eq!((fx.left(), fx.lock.status()), (vec![], OpStatus::default()));
    assert_eq!(fx.calls(), fx.whole()[..3]);
}

// B31, B4: проверка доступной версии читает `opkg info` без update, не меняет
// установку и замок; отсутствие записи и негодная версия — ошибка с причиной.
#[test]
fn b31_available_version_is_read_only_and_rejects_bad_record() {
    let fx = Fx::new("check");
    fx.publish(
        &format!(
            "Package: firc\nVersion: 0.9.0-1\nStatus: install user installed\n\n{}",
            entry("0.11.0-1", FILENAME, SHA, 5)
        ),
    );
    assert_eq!(fx.ops().available_version(), Ok("0.11.0-1".to_owned()));
    assert_eq!(fx.calls(), ["opkg info firc"]);
    assert_eq!(fx.lock.status(), OpStatus::default());
    assert_eq!(
        detect(&fx.d.join("root"), MINIMUM_VERSION).unwrap(),
        PackageInfo::Absent
    );

    fx.hook("info", "exit 0");
    assert!(matches!(fx.ops().available_version(), Err(PackageOpError::Info(m)) if m.contains("нет пакета firc")));

    fx.hook("info", "printf 'Package: firc\\nVersion: 0.11.0 bad\\nFilename: firc_x.ipk\\n'");
    assert!(matches!(fx.ops().available_version(), Err(PackageOpError::Info(m)) if m.contains("недопустимые символы")));

    fx.hook("info", "echo 'сбой info http://secret/x' >&2; exit 2");
    let e = fx.ops().available_version().unwrap_err();
    assert!(matches!(&e, PackageOpError::Info(m) if m.contains("сбой info [url]")), "{e}");
}

// B33: ошибка живёт до начала следующей операции.
#[test]
fn b33_next_operation_clears_previous_error() {
    let fx = Fx::new("clearerr");
    fx.hook("install", "exit 1");
    let e = fx.install().unwrap_err().to_string();
    assert_eq!(fx.lock.status().error, Some(e));
    fx.hook("install", &fx.installs(VERSION));
    let ops = fx.ops();
    let ready = ops.prepare_install().unwrap();
    assert_eq!(fx.lock.status().error, None);
    drop(ready);
    install(&ops).unwrap();
    assert_eq!(fx.lock.status(), OpStatus::default());
}

fn uninstall(ops: &PackageOps) -> Result<(), PackageOpError> {
    let (result, guard) = ops.prepare_uninstall()?.remove();
    drop(guard);
    result
}

// B27, B31, B33: удаление — только установленного пакета (ready или старая версия);
// при отсутствии и бинаре без пакета отказ до команд, ошибка в замке.
#[test]
fn b31_b33_uninstall_requires_installed_package() {
    let fx = Fx::new("un-absent");
    let e = uninstall(&fx.ops()).unwrap_err().to_string();
    assert!(e.contains("не установлен"), "{e}");
    assert!(fx.calls().is_empty());
    assert_eq!(fx.lock.status().error, Some(e));

    let fx = Fx::new("un-binary");
    fx.write("root/opt/bin/fircd", "x");
    let e = uninstall(&fx.ops()).unwrap_err().to_string();
    assert!(e.contains("без пакета"), "{e}");
    assert!(fx.calls().is_empty());

    for version in [VERSION, "0.9.3-1"] {
        let fx = Fx::new("un-old");
        fx.install_control(version);
        assert_eq!(uninstall(&fx.ops()), Ok(()));
        assert_eq!(fx.calls(), ["opkg remove firc"]);
        assert!(!fx.d.join("root/opt/lib/opkg/info/firc.control").exists());
        assert_eq!(fx.lock.status(), OpStatus::default());
    }
}

// B31, B33: remove идёт один раз под замком Action::Uninstall и сверяет отсутствие
// пакета; код 0 без удаления и ненулевой код — отказ с текстом opkg.
#[test]
fn b31_uninstall_calls_opkg_once_and_checks_result() {
    let fx = Fx::new("un-ok");
    fx.install_control(VERSION);
    let ops = fx.ops();
    let ready = ops.prepare_uninstall().unwrap();
    assert_eq!(
        fx.lock.status(),
        OpStatus { busy: true, action: Some(Action::Uninstall), error: None }
    );
    let (result, guard) = ready.remove();
    assert_eq!(result, Ok(()));
    assert_eq!(fx.calls(), ["opkg remove firc"]);
    assert_eq!(fx.lock.status().action, Some(Action::Uninstall));
    drop(guard);
    assert_eq!(fx.lock.status(), OpStatus::default());

    let fx = Fx::new("un-still");
    fx.install_control(VERSION);
    fx.hook("remove", "echo 'пакет занят' >&2; exit 0");
    let e = uninstall(&fx.ops()).unwrap_err();
    let text = e.to_string();
    assert!(matches!(e, PackageOpError::State(_)), "{text}");
    assert!(text.contains("пакет firc остался (версия 0.10.0-1)"), "{text}");
    assert!(text.ends_with("вывод opkg: пакет занят"), "{text}");
    assert!(fx.d.join("root/opt/lib/opkg/info/firc.control").exists());

    let fx = Fx::new("un-fail");
    fx.install_control(VERSION);
    fx.hook("remove", "echo 'нет прав http://secret/x' >&2; exit 4");
    let e = uninstall(&fx.ops()).unwrap_err();
    assert_eq!(e, PackageOpError::Uninstall("нет прав [url]".into()));
    assert!(fx.d.join("root/opt/lib/opkg/info/firc.control").exists());
    assert_eq!(fx.lock.status().error, Some(e.to_string()));
}

// B33: проверка предусловий вызывающего идёт под замком до команд; её отказ
// записывается, а занятый замок её не зовёт; abort удаляет ipk и пишет причину.
#[test]
fn b33_precheck_runs_under_lock_before_commands_and_abort_records() {
    let fx = Fx::new("precheck");
    let ops = fx.ops();
    let ready = ops
        .prepare_install_with(|| {
            assert_eq!(fx.lock.status().action, Some(Action::Install));
            assert!(fx.calls().is_empty());
            Err(PackageOpError::Refused("владелец не AWGM".into()))
        })
        .unwrap_err();
    assert_eq!(ready, PackageOpError::Refused("владелец не AWGM".into()));
    assert!(fx.calls().is_empty());
    assert_eq!(fx.lock.status().error, Some("операция отклонена: владелец не AWGM".into()));

    let fx = Fx::new("precheck-ok-abort");
    let ops = fx.ops();
    let ready = ops
        .prepare_install_with(|| {
            assert_eq!(fx.lock.status().action, Some(Action::Install));
            Ok(())
        })
        .unwrap();
    assert_eq!(fx.left(), ["firc.ipk"]);
    let guard = ready.abort("fircd не остановился");
    assert_eq!(fx.left(), Vec::<String>::new());
    assert_eq!(fx.calls(), fx.whole()[..3]);
    drop(guard);
    assert_eq!(
        fx.lock.status(),
        OpStatus { error: Some("fircd не остановился".into()), ..OpStatus::default() }
    );

    // Занятый замок: ни проверка, ни состояние, ни команды не трогаются.
    let fx = Fx::new("precheck-busy");
    fx.install_control(VERSION);
    let ops = fx.ops();
    let held = fx.lock.begin(Action::Restart).expect("замок свободен");
    let called = std::cell::Cell::new(false);
    assert_eq!(
        ops.prepare_upgrade_with(|| {
            called.set(true);
            Ok(())
        })
        .unwrap_err(),
        PackageOpError::Busy
    );
    assert_eq!(
        ops.prepare_uninstall_with(|| {
            called.set(true);
            Ok(())
        })
        .unwrap_err(),
        PackageOpError::Busy
    );
    assert!(!called.get());
    assert_eq!(
        fx.lock.status(),
        OpStatus { busy: true, action: Some(Action::Restart), error: None }
    );
    assert!(fx.calls().is_empty());
    drop(held);
}
