//! The display a `display@1` grant gives a sandbox (`sbx.display`). smolvm adds a screen and input
//! devices to the machine and serves them on a host port (`SMOLVM_DISPLAY`, `SMOLVM_VNC`); a
//! compositor from the image (labwc) draws to it, started here on every start.

use anyhow::{Context, Result, bail};

use super::Sandbox;
use crate::smolvm::{ExecSpec, Runner, Smolvm};
use crate::util::sh_quote;

/// The screen's size.
const SIZE: &str = "1280x800";

/// Where the session's sockets are: `/run` is emptied on every restart.
const RUNTIME_DIR: &str = "/run/smolbento/display";

/// What the workload and every command get to use the session
/// (tck: display@1/session-type). `DISPLAY` is for X11 applications, where the image has Xwayland.
pub const ENV: [(&str, &str); 4] = [
    ("XDG_SESSION_TYPE", "wayland"),
    ("XDG_RUNTIME_DIR", RUNTIME_DIR),
    ("WAYLAND_DISPLAY", "wayland-0"),
    ("DISPLAY", ":0"),
];

/// What `smolvm machine start` reads to give the machine a screen served on the host's `port`.
/// smolvm's server has no authentication, so it stays on loopback.
pub fn start_env(port: u16) -> [(String, String); 2] {
    [
        ("SMOLVM_DISPLAY".into(), SIZE.into()),
        ("SMOLVM_VNC".into(), format!("127.0.0.1:{port}")),
    ]
}

/// As root, for `$1` (the workload user). A machine's `/dev` has no node for the input devices
/// the kernel lists, and libinput takes only devices in the udev database, which nothing fills
/// here: both are written by hand, as smolvm's desktop example does.
const DEVICES: &str = r#"set -e
command -v labwc >/dev/null 2>&1 || { echo no-compositor; exit 0; }
[ -e /dev/dri/card0 ] || { echo no-screen; exit 0; }
d=/run/smolbento/display
mkdir -p /dev/input /run/udev/data "$d"
for e in /sys/class/input/event*; do
  [ -e "$e" ] || continue
  n=/dev/input/${e##*/} dev=$(cat "$e/dev")
  [ -e "$n" ] || mknod "$n" c "${dev%:*}" "${dev#*:}"
  case "$(cat "$e/device/name")" in *eyboard*) t=KEYBOARD ;; *) t=MOUSE ;; esac
  printf 'E:ID_INPUT=1\nE:ID_INPUT_%s=1\nG:seat\nQ:seat\n' "$t" > "/run/udev/data/c$dev"
  chown "$1" "$n"
done
chown "$1" /dev/dri/card0 "$d"
chmod 700 "$d""#;

/// As the workload user, who then owns the session's socket. No seat daemon: the user owns the
/// devices. Drawn in software, so it needs no GPU. Waits until applications can connect.
/// Without the session's own variables (`ENV`), which would have the compositor look for a
/// session to draw into, not the screen.
const SESSION: &str = r#"export XDG_RUNTIME_DIR=/run/smolbento/display
[ -S "$XDG_RUNTIME_DIR/wayland-0" ] && exit 0
unset WAYLAND_DISPLAY DISPLAY
(LIBSEAT_BACKEND=noop WLR_RENDERER=pixman labwc >/tmp/labwc.log 2>&1 &)
i=0
until [ -S "$XDG_RUNTIME_DIR/wayland-0" ]; do
  i=$((i + 1)); [ "$i" -lt 100 ] || { tail -n 5 /tmp/labwc.log >&2; exit 1; }; sleep 0.1
done"#;

/// `DEVICES` for `user` (an image's may be `user:group`).
pub(super) fn devices_cmd(user: &str) -> String {
    let (name, _) = super::labels::split_user(user);
    format!("sh -c {} sh {}", sh_quote(DEVICES), sh_quote(name))
}

/// Starts the session of a sandbox with a display grant, before its workload
/// (tck: display@1/session-usable). An image that can't hold one fails the start by the
/// capability's name (tck: display@1/required-unsatisfiable-refused).
pub(super) fn start_granted<R: Runner>(vm: &Smolvm<R>, sb: &Sandbox) -> Result<()> {
    if !sb.meta.rec.display {
        return Ok(());
    }
    let user = sb.meta.rec.workload_user(&sb.meta.name);
    let out = vm
        .exec_captured(&ExecSpec::sh(&sb.machine, "root", devices_cmd(user)))
        .context("preparing the display's devices")?;
    match out.stdout.trim() {
        "no-compositor" => bail!(
            "com.docker.sandbox/display@1: the image has no compositor (labwc); create the \
             sandbox with --kit display, which installs one"
        ),
        "no-screen" => bail!(
            "com.docker.sandbox/display@1: smolvm gave the machine no screen (/dev/dri/card0)"
        ),
        _ => {}
    }
    let out = vm.exec_output(&ExecSpec::sh(&sb.machine, user, SESSION))?;
    if out.code != 0 {
        bail!(
            "com.docker.sandbox/display@1: the compositor (labwc) didn't start: {}",
            out.stderr.trim()
        );
    }
    Ok(())
}
