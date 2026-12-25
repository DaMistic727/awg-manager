//! Тестовый стенд интеграции пакетных операций FIRC (B31, B33): корень роутера с
//! установкой opkg, подставными `opkg`, `awgm-fetch`, `fircd` и `S99firc`.
//!
//! Подставной `opkg` воспроизводит сценарии установки/удаления пакета вместе с
//! `postinst`/`prerm`: `postinst` зовёт `S99firc restart`, который не поднимает
//! демон при метке `disabled`; `prerm` останавливает службу, чистит состояние и
//! метку, но оставляет конфигурацию. Любой шаг можно заменить failure injection.

#![cfg(test)]

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

use awgm_devkit::TmpDir;
use flate2::Compression;
use flate2::write::GzEncoder;
use tar::{Builder, Header};

pub const PACKAGE_VERSION: &str = "0.10.0-1";
pub const PACKAGE_FILENAME: &str = "firc_0.10.0-1_entware_mipsel-3.4_kn.ipk";
pub const PACKAGE_SHA: &str = "504c14e2053fbc2d52e27511ea4b7cf0a12d184cd94039612f5383cd3a06224e";
pub const OTHER_FEED: &str = "Package: zlib\nVersion: 1.3.1-1\nFilename: zlib_1.3.1-1_mipsel-3.4.ipk\nSize: 10\nSHA256sum: 00\n\n";
pub const ENTWARE_CONF: &str = "src/gz entware http://bin.entware.net/mipselsf-k3.4\ndest root /\nlists_dir ext /opt/var/opkg-lists\narch all 100\narch mipsel-3.4 160\n";
pub const OUR_CONF: &str = "src/gz hoaxisr http://repo.hoaxisr.ru/mipsel-k3.4\n";

pub struct Fx {
    pub d: TmpDir,
    pub root: PathBuf,
    /// Открытые пишущие концы FIFO-сигналов: чтение ждёт байт, а не конец файла.
    holds: std::sync::Mutex<Vec<fs::File>>,
}

impl Fx {
    pub fn new(name: &str) -> Self {
        let d = TmpDir::new(&format!("pkgfx-{name}"));
        let root = d.join("root");
        fs::create_dir_all(root.join("opt/etc/opkg")).unwrap();
        fs::create_dir_all(root.join("opt/lib/opkg/info")).unwrap();
        fs::create_dir_all(root.join("opt/var/opkg-lists")).unwrap();
        fs::create_dir_all(root.join("opt/etc/firc")).unwrap();
        fs::create_dir_all(root.join("opt/var/lib/firc")).unwrap();
        fs::create_dir_all(root.join("opt/bin")).unwrap();
        fs::create_dir_all(root.join("opt/etc/init.d")).unwrap();

        let fx = Self {
            d,
            root,
            holds: std::sync::Mutex::new(Vec::new()),
        };
        let root = fx.root.clone();
        fx.root_write("opt/etc/opkg.conf", ENTWARE_CONF);
        fx.root_write("opt/etc/opkg/awg_manager.conf", OUR_CONF);
        fx.write("source.ipk", ipk_bytes(PACKAGE_VERSION));
        fx.write("available.version", PACKAGE_VERSION);
        fx.write("template.fircd", fx.fircd_template());
        fx.write("template.S99firc", fx.s99_template());
        fx.write("opkg-src", fx.opkg_template());
        fx.write("fetch-src", fx.fetch_template());
        fx.install_script(&fx.d.join("opkg-src"), &root.join("opt/bin/opkg"));
        fx.install_script(&fx.d.join("fetch-src"), &fx.d.join("awgm-fetch"));
        fx.publish_feed(PACKAGE_VERSION);
        fx
    }

    pub fn fetch(&self) -> PathBuf {
        self.d.join("awgm-fetch")
    }

    /// Делает вид, что пакет firc указанной версии уже установлен со своими файлами и
    /// конфигурацией по умолчанию.
    pub fn installed(&self, version: &str) -> &Self {
        fs::create_dir_all(self.root.join("opt/lib/opkg/info")).unwrap();
        fs::create_dir_all(self.root.join("opt/bin")).unwrap();
        fs::create_dir_all(self.root.join("opt/etc/init.d")).unwrap();
        self.root_write(
            "opt/lib/opkg/info/firc.control",
            format!("Package: firc\nVersion: {version}\n"),
        );
        self.install_script(&self.d.join("template.fircd"), &self.root.join("opt/bin/fircd"));
        self.install_script(&self.d.join("template.S99firc"), &self.root.join("opt/etc/init.d/S99firc"));
        if !self.root.join("opt/etc/firc/firc.conf").exists() {
            self.root_write("opt/etc/firc/firc.conf", "conf: user\n");
        }
        if !self.root.join("opt/etc/firc/groups.yaml").exists() {
            self.root_write("opt/etc/firc/groups.yaml", "groups: []\n");
        }
        if !self.root.join("opt/etc/firc/tunnels.yaml").exists() {
            self.root_write("opt/etc/firc/tunnels.yaml", "tunnels: []\n");
        }
        self
    }

    pub fn published(&self, version: &str) -> &Self {
        self.write("available.version", version);
        self.publish_feed(version);
        self
    }

    fn publish_feed(&self, version: &str) {
        let entry = record(version, PACKAGE_FILENAME, PACKAGE_SHA, 2244868);
        self.write("info", &entry);
        self.root_write("opt/var/opkg-lists/entware", gz(OTHER_FEED.as_bytes()));
        self.root_write("opt/var/opkg-lists/hoaxisr", gz(format!("{OTHER_FEED}{entry}").as_bytes()));
    }

    pub fn with_mark(&self) -> &Self {
        self.root_write("opt/etc/firc/disabled", "");
        self
    }

    pub fn has_mark(&self) -> bool {
        self.root.join("opt/etc/firc/disabled").exists()
    }

    pub fn write(&self, name: &str, body: impl AsRef<[u8]>) -> PathBuf {
        let path = self.d.join(name);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&path, body).unwrap();
        path
    }

    pub fn root_write(&self, relative: &str, body: impl AsRef<[u8]>) -> PathBuf {
        let path = self.root.join(relative);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&path, body).unwrap();
        path
    }

    pub fn root_read(&self, relative: &str) -> String {
        fs::read_to_string(self.root.join(relative)).unwrap_or_default()
    }

    pub fn mark(&self, name: &str) -> &Self {
        self.write(name, "");
        self
    }

    fn install_script(&self, src: &Path, dst: &Path) {
        let status = Command::new("install").arg("-m755").arg(src).arg(dst).status().unwrap();
        assert!(status.success());
    }

    fn lines(&self, name: &str) -> Vec<String> {
        fs::read_to_string(self.d.join(name))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    pub fn opkg_calls(&self) -> Vec<String> {
        self.lines("opkg.calls")
    }

    pub fn fetch_calls(&self) -> Vec<String> {
        self.lines("fetch.calls")
    }

    pub fn s99_calls(&self) -> Vec<String> {
        self.lines("s99.calls")
    }

    pub fn fircd_calls(&self) -> Vec<String> {
        self.lines("fircd.calls")
    }

    pub fn seq(&self) -> Vec<String> {
        self.lines("seq")
    }

    pub fn pids(&self, name: &str) -> Vec<libc::pid_t> {
        self.lines(name)
            .into_iter()
            .filter_map(|l| l.trim().parse().ok())
            .collect()
    }

    /// Создаёт FIFO и пару концов: чтение и запись.
    pub fn fifo(&self, name: &str) -> (fs::File, fs::File) {
        let path = self.d.join(name);
        use std::os::unix::ffi::OsStrExt;
        let raw = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: валидный C-путь, память не сохраняется.
        assert_eq!(0, unsafe { libc::mkfifo(raw.as_ptr(), 0o600) });
        let both = fs::File::options().read(true).write(true).open(&path).unwrap();
        let read = fs::File::open(&path).unwrap();
        let write = fs::File::options().write(true).open(&path).unwrap();
        drop(both);
        (read, write)
    }

    /// Скачивание замирает на воротах; `started` получает байт, когда загрузчик дошёл до
    /// ожидания. Возвращает (чтение `started`, чтение `done`, запись `gate`).
    pub fn hold_fetch(&self) -> (fs::File, fs::File, fs::File) {
        let (started, started_w) = self.fifo("fetch.started");
        let (done, done_w) = self.fifo("fetch.done");
        let (gate_r, gate_w) = self.fifo("fetch.gate");
        drop(gate_r);
        self.holds.lock().unwrap().extend([started_w, done_w]);
        (started, done, gate_w)
    }

    /// Установка `opkg install` замирает на воротах.
    pub fn hold_install(&self) -> (fs::File, fs::File, fs::File) {
        let (started, started_w) = self.fifo("install.started");
        let (done, done_w) = self.fifo("install.done");
        let (gate_r, gate_w) = self.fifo("opkg.install-gate");
        drop(gate_r);
        self.holds.lock().unwrap().extend([started_w, done_w]);
        (started, done, gate_w)
    }
}

impl Drop for Fx {
    fn drop(&mut self) {
        for pid in self.pids("fircd.pids") {
            // SAFETY: pid записан процессом стенда; SIGKILL не разыменовывает память.
            unsafe { let _ = libc::kill(pid, libc::SIGKILL); }
        }
        for pid in self.pids("standalone.pids") {
            // SAFETY: pid записан процессом стенда; SIGKILL не разыменовывает память.
            unsafe {
                let _ = libc::kill(pid, libc::SIGKILL);
                let _ = libc::kill(-pid, libc::SIGKILL);
            }
        }
    }
}

pub fn read_byte(mut f: fs::File) -> u8 {
    use std::io::Read;
    let mut b = [0u8; 1];
    f.read_exact(&mut b).unwrap();
    b[0]
}

pub fn enter_gate(f: &mut fs::File) {
    f.write_all(b"x\n").unwrap();
    f.flush().unwrap();
}

impl Fx {
    fn fircd_template(&self) -> String {
        let d = self.d.display();
        format!(
            r#"#!/bin/sh
D='{d}'
printf 'args:%s\n' "$*" >> "$D/fircd.calls"
printf 'fircd:%s\n' "$*" >> "$D/seq"
case " $* " in
  *" --release "*)
    printf 'release\n' >> "$D/fircd.ops"
    [ -f "$D/release.code" ] && exit "$(cat "$D/release.code")"
    exit 0 ;;
  *" --purge "*)
    printf 'purge\n' >> "$D/fircd.ops"
    [ -f "$D/purge.code" ] && exit "$(cat "$D/purge.code")"
    exit 0 ;;
esac
fd=
prev=
for arg in "$@"; do
  if [ "$prev" = "--ready-fd" ]; then fd=$arg; fi
  prev=$arg
done
printf '%s\n' "$$" >> "$D/fircd.pids"
if [ -f "$D/fircd.crash" ]; then exit 7; fi
if [ -n "$fd" ]; then
  if [ -f "$D/fircd.no-ready" ]; then
    :
  elif [ -f "$D/fircd.bad-ready" ]; then
    eval "printf 2 >&$fd"
    eval "exec $fd>&-"
  elif [ -f "$D/fircd.close-ready" ]; then
    eval "exec $fd>&-"
  else
    eval "printf 1 >&$fd"
    eval "exec $fd>&-"
  fi
fi
if [ -f "$D/fircd.ignore-term" ]; then
  trap '' TERM
  exec /bin/sleep 3600
fi
trap 'printf "term %s\n" "$$" >> "$D/fircd.terms"; printf "term\n" >> "$D/seq"; if [ -n "$p" ]; then kill "$p" 2>/dev/null; fi; exit 0' TERM
while :; do
  sleep 30 &
  p=$!
  wait "$p"
done
"#
        )
    }

    fn s99_template(&self) -> String {
        let d = self.d.display();
        format!(
            r#"#!/bin/sh
D='{d}'
R="$D/root"
printf 'args:%s\n' "$*" >> "$D/s99.calls"
printf 's99:%s\n' "$*" >> "$D/seq"
case "$1" in
  start)
    if [ -e "$R/opt/etc/firc/disabled" ]; then
      printf 'disabled\n' >> "$D/s99.events"
      exit 0
    fi
    if [ -f "$D/s99.start-fail" ]; then
      echo 'start failed' >&2
      exit 1
    fi
    if [ -f "$D/s99.start-hang" ]; then
      printf '%s\n' "$$" >> "$D/standalone.pids"
      while :; do sleep 30 & p=$!; wait "$p"; done
    fi
    if [ -x "$R/opt/bin/fircd" ]; then
      "$R/opt/bin/fircd" >/dev/null 2>&1 </dev/null &
      printf '%s\n' "$!" >> "$D/standalone.pids"
    fi
    exit 0 ;;
  stop)
    if [ -f "$D/s99.stop-fail" ]; then
      echo 'stop failed' >&2
      exit 1
    fi
    if [ -f "$D/standalone.pids" ]; then
      while read p; do kill "$p" 2>/dev/null; done < "$D/standalone.pids"
      rm -f "$D/standalone.pids"
    fi
    exit 0 ;;
  restart)
    "$0" stop || exit $?
    "$0" start ;;
  *) exit 2 ;;
esac
"#
        )
    }

    fn opkg_template(&self) -> String {
        let d = self.d.display();
        format!(
            r#"#!/bin/sh
D='{d}'
R="$D/root"
printf 'args:%s\n' "$*" >> "$D/opkg.calls"
printf 'opkg:%s\n' "$*" >> "$D/seq"
case "$1" in
  update)
    if [ -f "$D/opkg.update-fail" ]; then echo 'update failed' >&2; exit 2; fi
    echo 'Updated list of available packages'
    exit 0 ;;
  info)
    if [ -f "$D/opkg.info-fail" ]; then echo 'info failed' >&2; exit 1; fi
    cat "$D/info"
    exit 0 ;;
  install)
    if [ -f "$D/opkg.install-fail" ]; then msg=$(cat "$D/opkg.install-fail"); [ -n "$msg" ] || msg='install failed'; echo "$msg" >&2; exit 1; fi
    [ -f "$D/opkg.install-noop" ] && {{ echo 'nothing to do'; exit 0; }}
    if [ -p "$D/opkg.install-gate" ]; then
      exec 8< "$D/opkg.install-gate"
      exec 7> "$D/install.started"
      printf x >&7
      read _ <&8
    fi
    ver=$(cat "$D/opkg.install-version" 2>/dev/null) || ver=$(cat "$D/available.version")
    if [ -f "$D/opkg.install-old" ]; then ver=0.9.2-1; fi
    mkdir -p "$R/opt/lib/opkg/info" "$R/opt/bin" "$R/opt/etc/init.d" "$R/opt/etc/firc"
    printf 'Package: firc\nVersion: %s\n' "$ver" > "$R/opt/lib/opkg/info/firc.control"
    install -m 755 "$D/template.fircd" "$R/opt/bin/fircd"
    install -m 755 "$D/template.S99firc" "$R/opt/etc/init.d/S99firc"
    if [ ! -e "$R/opt/etc/firc/firc.conf" ]; then
      printf 'conf: default\n' > "$R/opt/etc/firc/firc.conf"
    fi
    if [ ! -e "$R/opt/etc/firc/groups.yaml" ]; then
      printf 'groups: []\n' > "$R/opt/etc/firc/groups.yaml"
    fi
    if [ ! -e "$R/opt/etc/firc/tunnels.yaml" ]; then
      printf 'tunnels: []\n' > "$R/opt/etc/firc/tunnels.yaml"
    fi
    if [ ! -f "$D/opkg.no-postinst" ]; then
      "$R/opt/etc/init.d/S99firc" restart >/dev/null 2>&1 || {{ echo 'postinst restart failed' >&2; exit 1; }}
    fi
    if [ -f "$D/opkg.fail-after" ]; then echo 'install failed after files' >&2; exit 1; fi
    if [ -p "$D/install.done" ]; then
      exec 9> "$D/install.done"
      printf x >&9
    fi
    echo 'Installing firc'
    exit 0 ;;
  remove)
    if [ -f "$D/opkg.remove-fail" ]; then msg=$(cat "$D/opkg.remove-fail"); [ -n "$msg" ] || msg='remove failed'; echo "$msg" >&2; exit 1; fi
    [ -f "$D/opkg.remove-noop" ] && {{ echo 'nothing removed'; exit 0; }}
    if [ -f "$D/opkg.prerm-stop-fail" ]; then echo 'prerm stop failed' >&2; exit 1; fi
    if [ -x "$R/opt/etc/init.d/S99firc" ]; then
      "$R/opt/etc/init.d/S99firc" stop >/dev/null 2>&1 || {{ echo 'prerm stop failed' >&2; exit 1; }}
    fi
    rm -f "$R/opt/etc/firc/disabled"
    rm -rf "$R/opt/var/lib/firc/tunnels" "$R/opt/var/lib/firc/lists"
    rm -f "$R/opt/var/lib/firc/rci-token" "$R/opt/var/lib/firc/opkgtun"
    if [ -f "$D/opkg.remove-partial" ]; then
      rm -f "$R/opt/lib/opkg/info/firc.control"
      echo 'partial remove' >&2
      exit 1
    fi
    rm -f "$R/opt/lib/opkg/info/firc.control" "$R/opt/bin/fircd" "$R/opt/etc/init.d/S99firc"
    if [ -f "$D/opkg.remove-gone-exit1" ]; then echo 'remove gone but failed' >&2; exit 1; fi
    exit 0 ;;
  *)
    echo "unknown command $1" >&2
    exit 90 ;;
esac
"#
        )
    }

    fn fetch_template(&self) -> String {
        let d = self.d.display();
        format!(
            r#"#!/bin/sh
D='{d}'
req=$(cat)
printf '%s\n' "$*" >> "$D/fetch.calls"
printf '%s\n' "$req" >> "$D/fetch.requests"
printf 'fetch\n' >> "$D/seq"
if [ -p "$D/fetch.gate" ]; then
  exec 8< "$D/fetch.gate"
  exec 7> "$D/fetch.started"
  printf x >&7
  read _ <&8
fi
if [ -f "$D/fetch.fail" ]; then
  code=$(cat "$D/fetch.fail")
  echo 'fetch failed' >&2
  exit "$code"
fi
out=${{req##*\"out\":\"}}
out=${{out%%\"*}}
cp "$D/source.ipk" "$out"
echo 'done 0000000000000000000000000000000000000000000000000000000000000000 1'
if [ -p "$D/fetch.done" ]; then
  exec 9> "$D/fetch.done"
  printf x >&9
fi
exit 0
"#
        )
    }
}

pub fn record(version: &str, filename: &str, sha: &str, size: u64) -> String {
    format!(
        "Package: firc\nVersion: {version}\nDepends: libc, socat\nArchitecture: mipsel-3.4\nFilename: {filename}\nSize: {size}\nSHA256sum: {sha}\nDescription: DNS-based routing.\n\n"
    )
}

pub fn ipk_bytes(version: &str) -> Vec<u8> {
    let tgz = |name: &str, body: &[u8]| {
        let mut tar = Builder::new(Vec::new());
        let mut header = Header::new_gnu();
        header.set_size(body.len() as u64);
        header.set_mode(0o644);
        tar.append_data(&mut header, name, body).unwrap();
        gz(&tar.into_inner().unwrap())
    };
    tgz(
        "control.tar.gz",
        &tgz("./control", format!("Package: firc\nVersion: {version}\n").as_bytes()),
    )
}

fn gz(bytes: &[u8]) -> Vec<u8> {
    let mut e = GzEncoder::new(Vec::new(), Compression::fast());
    e.write_all(bytes).unwrap();
    e.finish().unwrap()
}
