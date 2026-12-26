//! `bento volume ls|rm`: the kit volumes kept for sandbox names, and the removal `kit mounts rm`
//! shares.

use std::io::Write;
use std::path::Path;

use anyhow::{Context, Result, bail};
use serde::Serialize;

use crate::cli::Ctx;
use crate::cli::args::VolumeCmd;
use crate::kits::host_mount::{self, Kept};
use crate::kits::volume;
use crate::sandbox;
use crate::smolvm::Runner;

/// A volume as `volume ls --json` shows it, with sbx's names.
#[derive(Serialize)]
struct Row {
    name: String,
    sandbox: String,
    mount_path: String,
    size_bytes: u64,
}

pub fn run<R: Runner>(ctx: &mut Ctx<R>, cmd: VolumeCmd) -> Result<i32> {
    let root = ctx.paths.volumes();
    match cmd {
        VolumeCmd::Ls {
            sandbox,
            quiet,
            output,
        } => {
            let rows: Vec<Row> = (volume::kept(&root, sandbox.as_deref())?.into_iter())
                .map(|k| Row {
                    size_bytes: volume::disk_size(k.size),
                    name: k.id,
                    sandbox: k.owner,
                    mount_path: k.path,
                })
                .collect();
            if quiet {
                for r in &rows {
                    writeln!(&ctx.out, "{}", r.name)?;
                }
                return Ok(0);
            }
            let text = output.structured(&rows)?.unwrap_or_else(|| {
                let cells = (rows.iter())
                    .map(|r| {
                        vec![
                            r.name.clone(),
                            r.sandbox.clone(),
                            r.mount_path.clone(),
                            crate::util::human_bytes(r.size_bytes),
                        ]
                    })
                    .collect();
                crate::cli::table(&["NAME", "SANDBOX", "PATH", "SIZE"], cells)
            });
            write!(&ctx.out, "{text}")?;
        }
        VolumeCmd::Rm { names } => remove(ctx, &root, &names, "bento volume ls")?,
    }
    Ok(0)
}

/// Removes the directories or disks `ids` name under `root`, as `ls` lists them. Refuses one a
/// sandbox has: its contents are that sandbox's data.
pub(super) fn remove<R: Runner>(ctx: &Ctx<R>, root: &Path, ids: &[String], ls: &str) -> Result<()> {
    let sandboxes = sandbox::list(&ctx.vm)?;
    let kept = host_mount::kept(root)?;
    for id in ids {
        let k: &Kept = (kept.iter().find(|k| k.id == *id))
            .with_context(|| format!("nothing kept is named {id:?}; see: {ls}"))?;
        let host = k.host_path.display().to_string();
        let uses = |sb: &&sandbox::Sandbox| {
            let mut mounts = sb.meta.host_mounts.values().map(String::as_str);
            mounts.any(|h| h == host) || sb.meta.volume_disks().any(|d| d == host)
        };
        if let Some(sb) = sandboxes.iter().find(uses) {
            bail!(
                "{id}: sandbox {} mounts it; remove the sandbox first",
                sb.name()
            );
        }
        host_mount::remove(k)?;
        writeln!(&ctx.out, "Removed {id}")?;
    }
    Ok(())
}
