//! `bento mount` and `umount`: host folders added to a sandbox after its create. smolvm keeps one
//! only until the machine stops, so the sandbox's `sbx.mounts` label lists them and each start
//! adds them again (`sandbox::start`).

use std::io::Write;
use std::path::Path;

use anyhow::{Context, Result, bail};

use super::{Ctx, MountArgs, UmountArgs, lifecycle::check_sensitive};
use crate::provision;
use crate::sandbox::{self, Sandbox, labels};
use crate::smolvm::Runner;
use crate::util::clean_path;
use crate::workspace::{self, Workspace};

pub fn mount<R: Runner>(ctx: &Ctx<R>, a: &MountArgs) -> Result<i32> {
    let new = Workspace::parse(a.spec.strip_suffix(":rw").unwrap_or(&a.spec), &ctx.cwd)?;
    check_sensitive(ctx, [&new.path])?;
    let _lock = lock(ctx, &a.sandbox)?;
    let mut sb = sandbox::get(&ctx.vm, &a.sandbox)?;
    let (name, guest) = (a.sandbox.as_str(), new.guest());
    if sb.meta.cloned_repos().iter().any(|c| c.dir == guest) {
        bail!("{guest} is {name}'s clone; mount the folder at another path (HOST:TARGET)");
    }
    if let Some(m) = sb.meta.mounts().iter().find(|m| m.guest == guest) {
        if *m != new.mount() {
            bail!(
                "{name} already has {} mounted at {guest}\n  try: another path (HOST:TARGET), or \
                 bento umount for one added with bento mount",
                m.arg()
            );
        }
        writeln!(&ctx.out, "{} is already mounted in {name}", m.arg())?;
        return Ok(0);
    }
    provision::ensure_running(ctx, &mut sb)?;
    ctx.vm.mount_add(&sb.machine, &new.mount())?;
    let mut added = sb.meta.added_mounts.clone();
    added.push(new.label());
    save(ctx, &sb, &added).context("it's mounted, but only until the sandbox stops")?;
    writeln!(&ctx.out, "Mounted {} in {name}", new.mount().arg())?;
    Ok(0)
}

pub fn umount<R: Runner>(ctx: &Ctx<R>, a: &UmountArgs) -> Result<i32> {
    // Not `Workspace::parse`: the folder may be gone, or lead elsewhere by now.
    let spec = Workspace::from_label(a.spec.strip_suffix(":rw").unwrap_or(&a.spec));
    let target = (spec.target.as_ref()).map(|t| clean_path(Path::new(t)).display().to_string());
    let typed = clean_path(&ctx.cwd.join(&spec.path));
    let hosts = [workspace::resolved(&typed), typed];
    let _lock = lock(ctx, &a.sandbox)?;
    let sb = sandbox::get(&ctx.vm, &a.sandbox)?;
    let name = &a.sandbox;
    let mut added = sb.meta.added_mounts.clone();
    let asked = |m: &String| {
        let m = Workspace::from_label(m);
        // No target means the folder's own path, as sbx.
        let at = target
            .clone()
            .unwrap_or_else(|| m.path.display().to_string());
        hosts.contains(&m.path) && m.guest() == at
    };
    let Some(i) = added.iter().position(asked) else {
        bail!(
            "{} wasn't added to {name} with bento mount (added: {})",
            a.spec,
            if added.is_empty() {
                "none".into()
            } else {
                added.join(", ")
            }
        );
    };
    let gone = Workspace::from_label(&added.remove(i));
    if sb.is_running() {
        ctx.vm.mount_remove(&sb.machine, &gone.guest())?;
    }
    save(ctx, &sb, &added)?;
    writeln!(&ctx.out, "Unmounted {} from {name}", gone.mount().arg())?;
    Ok(0)
}

/// One change at a time: each writes the whole list, from the one it read.
fn lock<R: Runner>(ctx: &Ctx<R>, sandbox: &str) -> Result<std::fs::File> {
    sandbox::get(&ctx.vm, sandbox)?;
    crate::config::lock(&ctx.paths.cache.join("mounts").join(sandbox))
}

fn save<R: Runner>(ctx: &Ctx<R>, sb: &Sandbox, added: &[String]) -> Result<()> {
    let value = serde_json::to_string(added).expect("strings serialize");
    (ctx.vm.set_label(&sb.machine, labels::MOUNTS, &value)).context("saving the sandbox's mounts")
}

#[cfg(test)]
#[path = "mount_tests.rs"]
mod tests;
