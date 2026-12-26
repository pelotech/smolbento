//! `bento kit mounts ls|rm`: the directories kept for kits' host mounts (smolbento only; sbx has
//! no command for them).

use std::io::Write;

use anyhow::Result;

use crate::cli::Ctx;
use crate::cli::args::KitMountsCmd;
use crate::kits::host_mount;
use crate::smolvm::Runner;

pub fn run<R: Runner>(ctx: &mut Ctx<R>, cmd: KitMountsCmd) -> Result<i32> {
    let root = ctx.paths.kit_host_mounts();
    match cmd {
        KitMountsCmd::Ls { output } => {
            let kept = host_mount::kept(&root)?;
            let text = output.structured(&kept)?.unwrap_or_else(|| {
                let rows = kept
                    .iter()
                    .map(|k| {
                        vec![
                            k.id.clone(),
                            k.owner.clone(),
                            k.path.clone(),
                            k.host_path.display().to_string(),
                        ]
                    })
                    .collect();
                crate::cli::table(&["ID", "KIT", "PATH", "HOST PATH"], rows)
            });
            write!(&ctx.out, "{text}")?;
        }
        KitMountsCmd::Rm { ids } => {
            crate::cli::volume::remove(ctx, &root, &ids, "bento kit mounts ls")?;
        }
    }
    Ok(0)
}
