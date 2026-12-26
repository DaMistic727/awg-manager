//! Общий стенд пакетных операций FIRC: файлы фидов, ipk, подставные
//! `opkg`/`awgm-fetch`/`fircd`/`S99firc` (B31, B33).

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::Command;

use flate2::Compression;
use flate2::write::GzEncoder;
use tar::{Builder, Header};

pub const PACKAGE_VERSION: &str = "0.10.0-1";
pub const PACKAGE_FILENAME: &str = "firc_0.10.0-1_entware_mipsel-3.4_kn.ipk";
pub const PACKAGE_SHA: &str = "504c14e2053fbc2d52e27511ea4b7cf0a12d184cd94039612f5383cd3a06224e";
pub const OTHER_FEED: &str = "Package: zlib\nVersion: 1.3.1-1\nFilename: zlib_1.3.1-1_mipsel-3.4.ipk\nSize: 10\nSHA256sum: 00\n\n";
pub const ENTWARE_CONF: &str = "src/gz entware http://bin.entware.net/mipselsf-k3.4\ndest root /\nlists_dir ext /opt/var/opkg-lists\narch all 100\narch mipsel-3.4 160\n";
pub const OUR_CONF: &str = "src/gz hoaxisr http://repo.hoaxisr.ru/mipsel-k3.4\n";

pub fn write_file(path: &Path, body: impl AsRef<[u8]>) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, body).unwrap();
}

fn install_script(src: &Path, dst: &Path) {
    let status = Command::new("install").arg("-m755").arg(src).arg(dst).status().unwrap();
    assert!(status.success());
}

/// Создаёт корень роутера, конфигурацию opkg, шаблоны и подставные бинари.
pub fn init_fixture(dir: &Path, root: &Path) {
    for sub in [
        "opt/etc/opkg",
        "opt/lib/opkg/info",
        "opt/var/opkg-lists",
        "opt/etc/firc",
        "opt/var/lib/firc",
        "opt/bin",
        "opt/etc/init.d",
    ] {
        fs::create_dir_all(root.join(sub)).unwrap();
    }
    write_file(&root.join("opt/etc/opkg.conf"), ENTWARE_CONF);
    write_file(&root.join("opt/etc/opkg/awg_manager.conf"), OUR_CONF);
    write_file(&dir.join("source.ipk"), ipk_bytes(PACKAGE_VERSION));
    write_file(&dir.join("available.version"), PACKAGE_VERSION);
    write_file(&dir.join("template.fircd"), fircd_template(dir));
    write_file(&dir.join("template.S99firc"), s99_template(dir));
    write_file(&dir.join("opkg-src"), opkg_template(dir));
    write_file(&dir.join("fetch-src"), fetch_template(dir));
    install_script(&dir.join("opkg-src"), &root.join("opt/bin/opkg"));
    install_script(&dir.join("fetch-src"), &dir.join("awgm-fetch"));
    publish_feed(dir, root, PACKAGE_VERSION);
}

/// Ставит в корень пакет версии `version` с шаблонными бинарями и конфигами.
pub fn install_package_tree(dir: &Path, root: &Path, version: &str) {
    for sub in ["opt/lib/opkg/info", "opt/bin", "opt/etc/init.d", "opt/etc/firc"] {
        fs::create_dir_all(root.join(sub)).unwrap();
    }
    write_file(
        &root.join("opt/lib/opkg/info/firc.control"),
        format!("Package: firc\nVersion: {version}\n"),
    );
    install_script(&dir.join("template.fircd"), &root.join("opt/bin/fircd"));
    install_script(&dir.join("template.S99firc"), &root.join("opt/etc/init.d/S99firc"));
    for (file, body) in [
        ("firc.conf", "conf: user\n"),
        ("groups.yaml", "groups: []\n"),
        ("tunnels.yaml", "tunnels: []\n"),
    ] {
        let path = root.join("opt/etc/firc").join(file);
        if !path.exists() {
            write_file(&path, body);
        }
    }
}

/// Публикует `version` в фидах и `info`, чтобы установка выбрала её.
pub fn publish_feed(dir: &Path, root: &Path, version: &str) {
    write_file(&dir.join("available.version"), version);
    let entry = record(version, PACKAGE_FILENAME, PACKAGE_SHA, 2244868);
    write_file(&dir.join("info"), &entry);
    write_file(
        &root.join("opt/var/opkg-lists/entware"),
        gz(OTHER_FEED.as_bytes()),
    );
    write_file(
        &root.join("opt/var/opkg-lists/hoaxisr"),
        gz(format!("{OTHER_FEED}{entry}").as_bytes()),
    );
}

fn fircd_template(dir: &Path) -> String {
    let d = dir.display();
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

fn s99_template(dir: &Path) -> String {
    let d = dir.display();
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

fn opkg_template(dir: &Path) -> String {
    let d = dir.display();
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
if [ -f "$D/opkg.remove-mark-dir" ]; then mkdir -p "$R/opt/etc/firc/disabled"; fi
if [ -f "$D/opkg.remove-gone-exit1" ]; then echo 'remove gone but failed' >&2; exit 1; fi
exit 0 ;;
  *)
echo "unknown command $1" >&2
exit 90 ;;
esac
"#
    )
}

fn fetch_template(dir: &Path) -> String {
    let d = dir.display();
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

pub fn gz(bytes: &[u8]) -> Vec<u8> {
    let mut e = GzEncoder::new(Vec::new(), Compression::fast());
    e.write_all(bytes).unwrap();
    e.finish().unwrap()
}
