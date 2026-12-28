//! `bento display`: shows a sandbox's display (`display@1`) in the browser. smolvm serves it on a
//! loopback port of the host, with its own browser client.

use std::io::Write;

use anyhow::{Result, bail};

use super::{Ctx, DisplayArgs};
use crate::smolvm::Runner;
use crate::{bridge, sandbox};

pub fn run<R: Runner>(ctx: &mut Ctx<R>, a: &DisplayArgs) -> Result<i32> {
    let sb = sandbox::get(&ctx.vm, &a.sandbox)?;
    let name = sb.name();
    if !sb.meta.rec.display {
        bail!("sandbox '{name}' has no display; create it with --kit display");
    }
    // The port is the last start's: a stopped sandbox's serves nothing.
    let (true, Some(port)) = (sb.is_running(), sb.meta.display_port) else {
        bail!("sandbox '{name}' isn't running; `bento start {name}` first");
    };
    let url = format!("http://127.0.0.1:{port}/");
    writeln!(&ctx.out, "{url}")?;
    if !a.no_open
        && bridge::has_display(&ctx.env, cfg!(target_os = "linux"))
        && let Err(e) = bridge::open(&ctx.env, &url)
    {
        crate::warning!("couldn't open your browser: {e:#}");
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use crate::testutil::test_env;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn display_prints_and_opens_where_a_running_sandboxes_display_is_served() {
        let dir = tempfile::tempdir().unwrap();
        let (opener, opened) = (dir.path().join("open.sh"), dir.path().join("opened"));
        let script = format!("#!/bin/sh\necho \"$1\" >> '{}'\n", opened.display());
        std::fs::write(&opener, script).unwrap();
        std::fs::set_permissions(&opener, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut t = test_env(&[("SMOLBENTO_OPEN_CMD", opener.to_str().unwrap())]);
        t.sandboxes(&[
            (
                "shown",
                "running",
                &[("sbx.display", "true"), ("sbx.display-port", "5901")],
            ),
            (
                "off",
                "stopped",
                &[("sbx.display", "true"), ("sbx.display-port", "5901")],
            ),
            ("plain", "running", &[]),
        ]);
        t.sbt(&["display", "shown", "--no-open"]).unwrap();
        assert_eq!(t.stdout(), "http://127.0.0.1:5901/\n");
        assert_eq!(std::fs::read_to_string(&opened).unwrap_or_default(), "");
        t.sbt(&["display", "shown"]).unwrap();
        assert_eq!(
            std::fs::read_to_string(&opened).unwrap(),
            "http://127.0.0.1:5901/\n"
        );
        let e = t.sbt(&["display", "off"]).unwrap_err();
        assert!(format!("{e:#}").contains("isn't running"), "{e:#}");
        let e = t.sbt(&["display", "plain"]).unwrap_err();
        assert!(format!("{e:#}").contains("--kit display"), "{e:#}");
    }
}
