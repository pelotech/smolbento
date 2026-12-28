//! Turns a kit REF (a shipped kit's name, a path or a registry reference) into a `Kit`.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

use crate::ctx::Ctx;
use crate::kits::model::{Content, Kind, Kit, Source};
use crate::kits::registry::Pull;
use crate::kits::registry::auth::Logins;
use crate::kits::trust::signers;
use crate::kits::{registry, smolfile, trust, v2, v3};
use crate::provision::builder;
use crate::secrets::{RegistryEntry, SecretsFile};
use crate::smolvm::Runner;

/// The first line of a v3 kit descriptor.
pub(crate) const SYNTAX: &str = "# syntax=docker/sandbox-kit:3";

/// Whether a file's first line is the v3 syntax line, after an optional UTF-8 BOM.
pub(crate) fn starts_with_syntax(bytes: &[u8]) -> bool {
    let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    let first = bytes.split(|b| *b == b'\n').next().unwrap_or_default();
    String::from_utf8_lossy(first).trim_end() == SYNTAX
}

/// Kits shipped inside smolbento, by the bare name that loads them.
const BUILTINS: [(&str, &str); 6] = [
    (
        "antigravity-login",
        include_str!("../../kits/antigravity-login/antigravity-login.yaml"),
    ),
    (
        "claude-history",
        include_str!("../../kits/claude-history/claude-history.yaml"),
    ),
    (
        "clipboard",
        include_str!("../../kits/clipboard/clipboard.yaml"),
    ),
    ("display", include_str!("../../kits/display/display.yaml")),
    ("docker", include_str!("../../kits/docker/docker.yaml")),
    (
        "git-signing",
        include_str!("../../kits/git-signing/git-signing.yaml"),
    ),
];

/// The (name, descriptor) of the shipped kit a bare REF names.
fn builtin_entry(reference: &str) -> Option<&'static (&'static str, &'static str)> {
    BUILTINS.iter().find(|(n, _)| *n == reference)
}

/// Whether `reference` is a bare name for a kit shipped inside smolbento.
pub fn is_builtin(reference: &str) -> bool {
    builtin_entry(reference).is_some()
}

/// Bare names for kits smolbento publishes, loaded from their registry like any registry kit
/// (pulled, source- and signature-checked). The tag follows the kit's 0.x releases.
const ALIASES: [(&str, &str); 1] = [("nix", "ghcr.io/pelotech/smolbento/kits/nix:latest")];

/// The registry reference a bare alias names. Only the bare word: `./nix` is a path.
pub fn alias(reference: &str) -> Option<&'static str> {
    ALIASES
        .iter()
        .find(|(n, _)| *n == reference)
        .map(|(_, r)| *r)
}

/// The shipped kit a bare REF names. Only the bare word: `./docker` is a path.
pub fn builtin(reference: &str) -> Option<Result<Kit>> {
    let (name, yaml) = builtin_entry(reference)?;
    Some(v3::parse(yaml, Source::Builtin(name)).with_context(|| format!("shipped kit {name}")))
}

/// Loads the kit REF names. `trust::check` runs on the source before anything is read, built
/// or pulled. Built-in agent names are `agent`'s business, so `claude` never lands here;
/// shipped kits (`docker`) are found before any path or registry.
///
/// `offline` (`kit inspect|validate --offline`): like sbx, the source policy isn't checked, and
/// only what needs no network loads (a local v2 kit or Smolfile). A registry reference would be
/// pulled and a v3 source directory built (the builder pulls its base image), so both are
/// refused.
pub fn load_with<R: Runner>(ctx: &Ctx<R>, reference: &str, offline: bool) -> Result<Kit> {
    let pull = Pull::offline(offline);
    Ok(fetch(ctx, reference, pull, None, Position::Kit, &mut |_| {})?.0)
}

/// Where a reference was given, which decides how a name without `./` is read (sbx 0.53).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Position {
    /// Where an agent goes (`create REF`): a bare word is an agent, and anything else without
    /// `./` a registry reference, even when a directory of that name exists.
    Agent,
    /// Where only a kit goes (`--kit`, `kit validate|inspect|add`): an existing path wins.
    Kit,
}

/// What loading a kit fetches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fetch {
    /// A registry pull.
    Pull,
    /// A build of a v3 source directory.
    Build,
}

/// The registry logins a pull may use: those of the sandbox being created, else the host-wide
/// ones.
fn registries(secrets: &SecretsFile, sandbox: Option<&str>) -> Vec<RegistryEntry> {
    match sandbox {
        Some(s) => secrets.registries_for(s),
        None => secrets.host_registries(),
    }
}

/// Runs F with the logins of `registries` for SANDBOX, read from the secrets file.
pub(crate) fn with_logins<R: Runner, T>(
    ctx: &Ctx<R>,
    sandbox: Option<&str>,
    f: impl FnOnce(Logins) -> Result<T>,
) -> Result<T> {
    let registries = registries(&SecretsFile::load(&ctx.paths)?, sandbox);
    f(Logins::new(&registries, &*ctx.store))
}

/// Pulls REF with PULL_KIT (calling `before` first) unless `pull` lets the cache answer, and
/// refuses under `Pull::Never`; also returns whether that added no blob to the cache.
fn pull_noting(
    reference: &str,
    pin: Option<&str>,
    cache: &Path,
    pull: Pull,
    before: &mut dyn FnMut(Fetch),
    pull_kit: impl FnOnce() -> Result<Kit>,
) -> Result<(Kit, bool)> {
    if let Some(kit) = registry::cached(reference, pin, cache, pull)? {
        return Ok((kit, true));
    }
    if pull == Pull::Never {
        bail!("kit {reference} isn't in the kit cache, and --pull never can't fetch it");
    }
    before(Fetch::Pull);
    let blobs = entries(&registry::store_dir(cache));
    let kit = pull_kit()?;
    Ok((kit, entries(&registry::store_dir(cache)) == blobs))
}

/// The kit and whether loading it added nothing to the kit cache (true when there was nothing to
/// pull or build), with `reference` recorded as typed. Calls `before` just before it pulls or
/// builds the kit.
pub fn fetch<R: Runner>(
    ctx: &Ctx<R>,
    reference: &str,
    pull: Pull,
    sandbox: Option<&str>,
    position: Position,
    before: &mut dyn FnMut(Fetch),
) -> Result<(Kit, bool)> {
    let offline = pull == Pull::Never;
    let reference = alias(reference).unwrap_or(reference);
    let (mut kit, cached) = if let Some(kit) = builtin(reference) {
        (kit?, true)
    } else {
        let located = locate(ctx, reference, offline, position)?;
        // kit.requireSignature, checked before anything is pulled, built or read. --offline
        // skips it, as sbx documents (and never reaches a registry).
        let require = !offline && ctx.settings.bool("kit.requireSignature")?;
        if require && let Located::V2(p) | Located::V3(p) | Located::Smolfile(p) = &located {
            return Err(signers::refuse_local(reference, p));
        }
        match located {
            Located::Registry(r) => with_logins(ctx, sandbox, |logins| {
                let verified = if require {
                    Some(signers::verify_registry(&r, &ctx.settings, logins)?)
                } else {
                    None
                };
                let cache = ctx.paths.kit_cache();
                let pin = verified.as_deref();
                pull_noting(&r, pin, &cache, pull, before, || {
                    registry::pull(&r, pin, &cache, logins)
                })
            })?,
            Located::V2(dir) => (v2::parse(&read_spec(&dir)?, &dir)?, true),
            Located::V3(_) if offline => bail!(
                "kit {reference} is a v3 source kit and --offline has no kit builder: building it \
                 needs the network; run without --offline"
            ),
            Located::V3(dir) => load_v3(ctx, &dir, before)?,
            Located::Smolfile(path) => (smolfile::load(&path)?, true),
        }
    };
    kit.reference = Some(reference.to_string());
    Ok((kit, cached))
}

/// Loads built-in agent `name`'s published kit (`agents::kit_ref`): pulled from Docker Hub, or
/// read from its stand-in under `SMOLBENTO_AGENT_KITS_DIR` (the only place a stand-in is read).
/// `pin` (a template's recorded digest) loads that version, from the kit cache when it's there;
/// `offline` (`--pull never`) refuses a pull. Like smolbento's own kits it skips
/// `kit.allowedSources` and `kit.requireSignature` (sbx's kits are unsigned). Also returns
/// whether loading it added nothing to the kit cache. `before` is called just before a pull.
pub fn agent<R: Runner>(
    ctx: &Ctx<R>,
    name: &str,
    pin: Option<&str>,
    pull: Pull,
    sandbox: Option<&str>,
    before: &mut dyn FnMut(Fetch),
) -> Result<(Kit, bool)> {
    let reference =
        crate::agents::kit_ref(&ctx.env, name).with_context(|| crate::agents::unknown(name))?;
    let source = Source::Agent(reference.clone());
    let cache = ctx.paths.kit_cache();
    let (mut kit, cached) = if ctx.env.contains_key(crate::agents::KITS_DIR_ENV) {
        let kit = registry::read_layout(Path::new(&reference), source.clone())
            .with_context(|| format!("loading agent kit {reference}"))?;
        (kit, true)
    } else {
        pull_noting(&reference, pin, &cache, pull, before, || {
            with_logins(ctx, sandbox, |logins| {
                registry::pull(&reference, pin, &cache, logins)
                    .with_context(|| format!("pulling agent kit {reference}"))
            })
        })?
    };
    kit.source = source;
    kit.reference = Some(name.to_string());
    Ok((kit, cached))
}

/// A kit record's ref without its `@sha256:…` pin.
pub fn unpinned(reference: &str) -> &str {
    match reference.rsplit_once('@') {
        Some((base, d)) if d.starts_with("sha256:") => base,
        _ => reference,
    }
}

/// Loads a template's recorded kit by its record `reference` (`ref@sha256:…`, a local path, or
/// `builtin:NAME`). A pinned registry kit already in the kit cache needs no network; `offline`
/// (`--pull never`) refuses one that isn't. `agent`: the record is built-in agent `agent`'s kit,
/// loaded by `agent` (exempt from kit policy, as at create). Every other kit meets kit
/// policy as at create (an imported template may come from someone else): `kit.allowedSources`
/// and `kit.allowLocalKits`, and `kit.requireSignature`, which refuses local kits and verifies a
/// registry kit's pinned digest (so it needs the registry, even with `--pull never`).
pub fn pinned<R: Runner>(
    ctx: &Ctx<R>,
    reference: &str,
    offline: bool,
    agent: Option<&str>,
    sandbox: Option<&str>,
    before: &mut dyn FnMut(Fetch),
) -> Result<(Kit, bool)> {
    if let Some(name) = reference.strip_prefix("builtin:") {
        let kit = builtin(name).with_context(|| format!("unknown shipped kit {name}"))??;
        return Ok((kit, true));
    }
    let base = unpinned(reference);
    let digest = (base != reference).then(|| &reference[base.len() + 1..]);
    let pull = Pull::offline(offline);
    if let Some(name) = agent {
        return self::agent(ctx, name, digest, pull, sandbox, before);
    }
    let path = Path::new(base);
    let require = ctx.settings.bool("kit.requireSignature")?;
    let (mut kit, cached) = if path.is_absolute() {
        trust::check(&Source::Local(path.into()), &ctx.settings)?;
        if require {
            return Err(signers::refuse_local(base, path));
        }
        let v3_source = (path.is_dir() && !is_v2_dir(path)) || is_descriptor(path);
        if offline && v3_source {
            bail!(
                "kit {base} is a v3 source kit: --pull never can't build it (the kit builder \
                 needs the network); run without --pull never"
            );
        }
        fetch(ctx, base, pull, sandbox, Position::Kit, before)?
    } else {
        trust::check(&Source::Registry(base.into()), &ctx.settings)?;
        let verified = if require {
            if offline {
                bail!(
                    "kit {base}: kit.requireSignature verifies it at the registry, which --pull \
                     never can't reach"
                );
            }
            Some(with_logins(ctx, sandbox, |logins| {
                signers::verify_registry(reference, &ctx.settings, logins)
            })?)
        } else {
            None
        };
        // Load the digest the signature check verified, not whatever the tag (or a remembered
        // tag) answers now. A recorded digest stays authoritative.
        let digest = digest.or(verified.as_deref());
        let cache = ctx.paths.kit_cache();
        pull_noting(base, digest, &cache, pull, before, || {
            with_logins(ctx, sandbox, |logins| {
                registry::pull(base, digest, &cache, logins)
            })
        })?
    };
    kit.reference = Some(base.to_string());
    Ok((kit, cached))
}

/// How many entries `dir` has (0 when it doesn't exist).
fn entries(dir: &Path) -> usize {
    fs::read_dir(dir).map_or(0, |d| d.count())
}

/// The name `load_with` gives the kit REF names where the agent goes (the sandbox is named after
/// it), without pulling or building it: trust is checked, then the name comes from the source (or
/// a v2 `spec.yaml`'s `name`).
pub fn kit_name<R: Runner>(ctx: &Ctx<R>, reference: &str) -> Result<String> {
    let reference = alias(reference).unwrap_or(reference);
    if let Some((name, _)) = builtin_entry(reference) {
        return v3::name_from_source(&Source::Builtin(name));
    }
    match locate(ctx, reference, false, Position::Agent)? {
        Located::Registry(r) => v3::name_from_source(&Source::Registry(r)),
        Located::V2(dir) => v2::name_in(&read_spec(&dir)?, &dir),
        Located::V3(dir) => v3::name_from_source(&Source::Local(dir)),
        Located::Smolfile(path) => v3::name_from_source(&Source::Smolfile(path)),
    }
}

/// A v2 kit directory's `spec.yaml`.
fn read_spec(dir: &Path) -> Result<String> {
    let spec = dir.join("spec.yaml");
    fs::read_to_string(&spec).with_context(|| format!("reading {}", spec.display()))
}

/// Where a kit REF points, after its trust check.
enum Located {
    Registry(String),
    V2(PathBuf),
    /// The kit directory (a descriptor file's parent).
    V3(PathBuf),
    Smolfile(PathBuf),
}

/// Refuses the kit sources sbx takes that smolbento doesn't: ZIP files and `git+` URLs.
pub fn check_kind(reference: &str) -> Result<()> {
    if reference.starts_with("git+") {
        bail!(
            "kit {reference}: git kit sources are not supported; clone the repository and use \
             the kit's directory"
        );
    }
    if reference.ends_with(".zip") {
        bail!("kit {reference}: ZIP kits are not supported; unzip it and use the directory");
    }
    Ok(())
}

fn locate<R: Runner>(
    ctx: &Ctx<R>,
    reference: &str,
    offline: bool,
    position: Position,
) -> Result<Located> {
    check_kind(reference)?;
    let Some(path) = local_path(ctx, reference, position)? else {
        // Like sbx, a registry reference has a `/` (a tag alone isn't one: `alpine:3` is not).
        if !reference.contains('/') {
            bail!(
                "kit reference \"{reference}\": not a local path and does not look like a \
                 registry reference"
            );
        }
        if offline {
            bail!("kit {reference} is a registry reference; --offline takes only local kits");
        }
        trust::check(&Source::Registry(reference.to_string()), &ctx.settings)?;
        return Ok(Located::Registry(reference.to_string()));
    };
    // The local check is the same for every local kind, so it runs before anything is read.
    if !offline {
        trust::check(&Source::Local(path.clone()), &ctx.settings)?;
    }
    if path.is_dir() {
        return Ok(if is_v2_dir(&path) {
            Located::V2(path)
        } else {
            Located::V3(path)
        });
    }
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();
    if name == "Smolfile" || name.ends_with(".smolfile") {
        return Ok(Located::Smolfile(path));
    }
    if is_descriptor(&path) {
        // buildx needs the whole directory as its context.
        let dir = path.parent().context("kit file has no parent directory")?;
        return Ok(Located::V3(dir.to_path_buf()));
    }
    bail!(
        "{} isn't a kit: expected a directory, a Smolfile or a kit descriptor",
        path.display()
    )
}

/// A canonical host path when REF is an explicit path (`/x`, `./x`, `../x`, `~/x`, `.`, `..`) or,
/// in kit position, a name that exists here; else `None`.
pub(crate) fn local_path<R: Runner>(
    ctx: &Ctx<R>,
    reference: &str,
    position: Position,
) -> Result<Option<PathBuf>> {
    // `cwd.join("")` is the current directory, which exists: an empty reference would load it.
    if reference.is_empty() {
        bail!("an empty kit reference names no kit");
    }
    let path =
        crate::util::expand_home(reference, &ctx.env)?.unwrap_or_else(|| ctx.cwd.join(reference));
    let looks_local = [".", ".."].contains(&reference)
        || ["/", "./", "../", "~/"]
            .iter()
            .any(|p| reference.starts_with(p))
        || (position == Position::Kit && path.exists());
    if !looks_local {
        return Ok(None);
    }
    match path.canonicalize() {
        Ok(p) => Ok(Some(p)),
        Err(_) => bail!("kit path {reference} doesn't exist"),
    }
}

/// Builds the kit; also returns whether the build's output was already in the cache.
fn load_v3<R: Runner>(
    ctx: &Ctx<R>,
    dir: &Path,
    before: &mut dyn FnMut(Fetch),
) -> Result<(Kit, bool)> {
    let source = Source::Local(dir.to_path_buf());
    // Before a build is announced. The build looks again.
    descriptor(dir)?;
    before(Fetch::Build);
    let outputs = ctx.paths.kit_cache().join("built");
    let known = entries(&outputs);
    let built = builder::build(ctx, dir)?;
    let cached = entries(&outputs) == known;
    Ok((registry::read_layout(&built, source)?, cached))
}

/// The file name of the one v3 descriptor in `dir` (upstream names it after the kit, e.g.
/// `claude-mixin.yaml`).
pub(crate) fn descriptor(dir: &Path) -> Result<String> {
    let (mut found, mut broken) = (Vec::new(), None);
    for entry in fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
        let path = entry
            .with_context(|| format!("reading {}", dir.display()))?
            .path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if is_descriptor(&path) {
            found.push(name.to_string());
        } else if let Some(e) = yaml_error(&path) {
            broken = Some(format!("{name} isn't valid YAML: {e}"));
        }
    }
    found.sort();
    match (found.len(), broken) {
        (1, _) => Ok(found.remove(0)),
        // A file that doesn't parse can't show its `schemaVersion`.
        (0, Some(broken)) => bail!("{} isn't a kit: {broken}", dir.display()),
        (0, None) => bail!(
            "{} isn't a kit: no spec.yaml or kit descriptor (a *.yaml with `schemaVersion: \"3\"`)",
            dir.display()
        ),
        _ => bail!(
            "{} has several kit descriptors ({}); keep one *.yaml with `schemaVersion: \"3\"`",
            dir.display(),
            found.join(", ")
        ),
    }
}

fn is_yaml_file(path: &Path) -> bool {
    let yaml = matches!(
        path.extension().and_then(|e| e.to_str()),
        Some("yaml" | "yml")
    );
    yaml && path.is_file()
}

/// Why a `*.yaml`/`*.yml` file doesn't parse; `None` when it does or isn't one.
fn yaml_error(path: &Path) -> Option<String> {
    let text = fs::read_to_string(path)
        .ok()
        .filter(|_| is_yaml_file(path))?;
    serde_saphyr::from_str::<serde_json::Value>(&text)
        .err()
        .map(|e| e.to_string())
}

/// A v3 kit descriptor: a `*.yaml`/`*.yml` file whose first line is the v3 syntax line (after an
/// optional BOM) or, as sbx reads it, whose `schemaVersion` is 3 whatever the file is called.
fn is_descriptor(path: &Path) -> bool {
    is_yaml_file(path)
        && fs::read(path).is_ok_and(|b| starts_with_syntax(&b) || schema_version_3(&b))
}

fn schema_version_3(yaml: &[u8]) -> bool {
    let doc = std::str::from_utf8(yaml)
        .ok()
        .and_then(|y| serde_saphyr::from_str::<serde_json::Value>(y).ok());
    match doc.as_ref().and_then(|d| d.get("schemaVersion")) {
        Some(serde_json::Value::String(v)) => v == "3",
        Some(v) => v.as_u64() == Some(3),
        None => false,
    }
}

/// Whether `dir` holds a v2 kit: a `spec.yaml` that isn't a v3 descriptor.
fn is_v2_dir(dir: &Path) -> bool {
    let spec = dir.join("spec.yaml");
    spec.is_file() && !is_descriptor(&spec)
}

/// Gives a workload kit its command or refuses it with sbx's error. v3 has its image config's;
/// a v2 kit without `sandbox.entrypoint`/`command` takes its `sandbox.image`'s Entrypoint+Cmd.
/// A Smolfile is smolvm's, so its sandbox gets a login shell (`kit_plan`).
/// `sandbox` is the one being created, whose registry logins the image lookup may use.
pub fn check_launchable<R: Runner>(
    ctx: &Ctx<R>,
    kit: &mut Kit,
    sandbox: Option<&str>,
) -> Result<()> {
    // A v2 workload, local or published, may leave its command to its image.
    if kit.kind == Kind::Workload && kit.command.is_none() && kit.v2 {
        match &kit.content {
            Content::Image(image) => {
                kit.command = with_logins(ctx, sandbox, |logins| {
                    registry::image_command(image, &ctx.paths.kit_cache(), logins)
                })?;
            }
            Content::None => bail!("workload kit declares no image or command"),
            _ => {}
        }
    }
    if kit.kind == Kind::Workload
        && kit.command.is_none()
        // R31: a Smolfile defines its own workload (sbx has no Smolfile kits); it keeps `shell`'s.
        && !matches!(kit.source, Source::Smolfile(_))
    {
        bail!(
            "workload kit image declares no ENTRYPOINT or CMD; the image config is the runtime \
             contract"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::*;

    fn load<R: Runner>(ctx: &Ctx<R>, reference: &str) -> Result<Kit> {
        load_with(ctx, reference, false)
    }

    fn allow_local() -> TestEnv {
        test_env(&[("SMOLBENTO_KIT_ALLOW_LOCAL_KITS", "true")])
    }

    const V2: &str = "schemaVersion: \"2\"\nkind: mixin\nname: my-kit\n";

    /// Local kits allowed and signatures required, with these trusted signers.
    fn require_signatures(signers: &str) -> TestEnv {
        test_env(&[
            ("SMOLBENTO_KIT_ALLOW_LOCAL_KITS", "true"),
            ("SMOLBENTO_KIT_REQUIRE_SIGNATURE", "true"),
            ("SMOLBENTO_KIT_TRUSTED_SIGNERS", signers),
            ("SMOLBENTO_KIT_ALLOWED_SOURCES", r#"["*"]"#),
        ])
    }

    const POLICY: &str = "cannot be installed \u{2014} kit.requireSignature=true and no trusted \
                          signature was found: kit signature required by policy: ";

    #[test]
    fn required_signatures_refuse_local_kits() {
        let t = require_signatures(r#"[{"key":"/k.pub"}]"#);
        let dir = t.ctx.cwd.join("mykit");
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("spec.yaml"), V2).unwrap();
        let e = load(&t.ctx, "./mykit").unwrap_err().to_string();
        assert!(
            e.starts_with(&format!(
                "kit \"./mykit\" {POLICY}./mykit is not signed; sign it"
            )),
            "{e}"
        );
        assert!(e.contains("\ntry: bento kit sign --help"), "{e}");
        fs::write(dir.join("kit.sig.bundle"), "{}").unwrap();
        let e = load(&t.ctx, "./mykit").unwrap_err().to_string();
        assert!(
            e.contains("./mykit: verifying a local kit's kit.sig.bundle isn't supported yet"),
            "{e}"
        );
        // --offline skips the policy, as sbx documents; shipped kits are exempt.
        load_with(&t.ctx, "./mykit", true).unwrap();
        load(&t.ctx, "docker").unwrap();
    }

    #[test]
    fn required_signatures_with_no_signers_stop_before_the_registry() {
        let t = require_signatures("[]");
        let e = load(&t.ctx, "localhost:1/k:1").unwrap_err().to_string();
        assert!(
            e.starts_with(&format!(
                "kit \"localhost:1/k:1\" {POLICY}no trusted signers are configured; set \
                 kit.trustedSigners, or disable kit.requireSignature"
            )),
            "{e}"
        );
    }

    #[test]
    fn a_v2_directory_loads_as_v2() {
        let t = allow_local();
        let dir = t.ctx.cwd.join("kit");
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("spec.yaml"), V2).unwrap();
        let k = load(&t.ctx, "./kit").unwrap();
        assert_eq!(k.name, "my-kit");
        assert_eq!(k.source, Source::Local(dir.canonicalize().unwrap()));
        assert!(k.v2);
        assert!(t.calls().is_empty());
    }

    #[test]
    fn a_dot_slash_name_is_a_path_in_either_position() {
        let t = allow_local();
        let dir = t.ctx.cwd.join("kit");
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("spec.yaml"), V2).unwrap();
        assert_eq!(load(&t.ctx, "./kit").unwrap().name, "my-kit");
        assert_eq!(kit_name(&t.ctx, "./kit").unwrap(), "my-kit");
        // Bare, only where a kit goes (see the two tests below).
        assert!(kit_name(&t.ctx, "kit").is_err());
    }

    #[test]
    fn a_smolfile_path_loads_as_smolfile() {
        let t = allow_local();
        let p = t.ctx.cwd.join("dev.smolfile");
        fs::write(&p, "image = \"alpine\"\n").unwrap();
        let k = load(&t.ctx, "./dev.smolfile").unwrap();
        assert_eq!(k.source, Source::Smolfile(p.canonicalize().unwrap()));
    }

    /// `kits/nix/nix.yaml` is built by Buildx from its `# syntax` line, and its `build:` is a
    /// literal block; a tool that rewrites the YAML (release-please's YAML updater did) breaks
    /// both, and the published build with them.
    #[test]
    fn the_nix_kit_source_keeps_its_syntax_line_and_build_block() {
        let yaml = include_str!("../../kits/nix/nix.yaml");
        assert!(
            yaml.starts_with("# syntax=docker/sandbox-kit:3\n"),
            "{yaml}"
        );
        assert!(yaml.contains("\nbuild: |\n"), "{yaml}");
        // Docker's base image prints each kit's `version:` line in the login banner, stripping
        // only spaces and quotes, so the line carries no comment: release-please's markers go
        // around it instead.
        assert!(
            yaml.contains("# x-release-please-start-version\nversion: \""),
            "{yaml}"
        );
        let line = yaml.lines().find(|l| l.starts_with("version:")).unwrap();
        assert!(!line.contains('#'), "{line}");
        let kit = v3::parse(yaml, Source::Local("kits/nix".into())).unwrap();
        assert_eq!(kit.name, "nix");
        // tck: sbx@1/environment-hooks: a hook reading WORKSPACE_DIR must list it to get it.
        let readers: Vec<_> = kit
            .caps
            .iter()
            .filter_map(|c| match &c.body {
                crate::kits::model::CapBody::Lifecycle(l) => Some(&l.startup),
                _ => None,
            })
            .flatten()
            .filter(|h| format!("{:?}", h.command).contains("WORKSPACE_DIR"))
            .collect();
        assert!(!readers.is_empty());
        for h in readers {
            assert!(h.env.contains(&"WORKSPACE_DIR".to_string()), "{h:?}");
        }
    }

    #[test]
    fn docker_is_the_shipped_mixin_and_trusted_without_local_kits() {
        use crate::kits::model::{CapBody, Kind};
        let t = test_env(&[("SMOLBENTO_KIT_ALLOW_LOCAL_KITS", "false")]);
        let k = load(&t.ctx, "docker").unwrap();
        assert_eq!(k.name, "docker");
        assert_eq!(k.source, Source::Builtin("docker"));
        assert_eq!(k.kind, Kind::Mixin);
        assert!(
            k.provides.is_empty(),
            "it only starts dockerd: {:?}",
            k.provides
        );
        // One engine request: no volumes, elevation or hooks of its own.
        let caps: Vec<&CapBody> = k.caps.iter().map(|c| &c.body).collect();
        assert_eq!(caps, [&CapBody::Dockerd { auto_start: true }]);
        assert_eq!(kit_name(&t.ctx, "docker").unwrap(), "docker");
        assert!(t.calls().is_empty());
    }

    /// The shipped file: loadable by its bare name with local kits off, with release-please's
    /// markers around a comment-free `version:` line (as `kits/nix`), and asking for the SSH agent
    /// for git signatures only.
    #[test]
    fn git_signing_is_a_shipped_mixin_with_a_git_only_agent_grant() {
        use crate::kits::model::{CapBody, Kind, SshPhase};
        let yaml = include_str!("../../kits/git-signing/git-signing.yaml");
        assert!(
            yaml.starts_with("# syntax=docker/sandbox-kit:3\n"),
            "{yaml}"
        );
        assert!(
            yaml.contains("# x-release-please-start-version\nversion: \""),
            "{yaml}"
        );
        let line = yaml.lines().find(|l| l.starts_with("version:")).unwrap();
        assert!(!line.contains('#'), "{line}");

        let t = test_env(&[("SMOLBENTO_KIT_ALLOW_LOCAL_KITS", "false")]);
        let k = load(&t.ctx, "git-signing").unwrap();
        assert_eq!(k.name, "git-signing");
        assert_eq!(k.source, Source::Builtin("git-signing"));
        assert_eq!(k.kind, Kind::Mixin);
        assert_eq!(kit_name(&t.ctx, "git-signing").unwrap(), "git-signing");
        assert!(t.calls().is_empty());

        let cap = |ty: &str| {
            let ty = format!("com.docker.sandbox/{ty}");
            k.caps
                .iter()
                .find(|c| c.ty == ty)
                .unwrap_or_else(|| panic!("no {ty}"))
        };
        assert!(!cap("git-identity@1").optional);
        let agent = cap("ssh-agent@1");
        assert!(agent.optional, "a host with no SSH agent still creates");
        assert_eq!(
            agent.body,
            CapBody::SshAgent {
                phases: vec![SshPhase::Runtime],
                unrestricted: false,
                sign: vec!["git".into()],
                authenticate: vec![],
            }
        );
        // Offered under both versions: a sandbox uses the one its other kits offer too.
        assert!(
            yaml.contains("com.docker.sandbox/agent-context@1\n"),
            "{yaml}"
        );
        let CapBody::AgentContext(note) = &cap("agent-context@2").body else {
            panic!("agent-context@2");
        };
        assert!(note.content.contains("signed"), "{}", note.content);
        // Nothing is looked up anywhere: no network rule, and git 2.36's condition isn't probed.
        assert!(
            !k.caps
                .iter()
                .any(|c| matches!(c.body, CapBody::Network { .. }))
        );
        assert!(
            !yaml.contains("gh api") && !yaml.contains("mktemp"),
            "{yaml}"
        );

        // Tags aren't signed by default: `tag.gpgSign` would make a plain `git tag v1` ask for a
        // message. The note can't promise limits a built-in agent's own SSH agent doesn't have.
        assert!(
            !yaml.contains("tag.gpgSign") && !yaml.contains("[tag]"),
            "{yaml}"
        );
        assert!(note.content.contains("git tag -s"), "{}", note.content);
        assert!(!note.content.contains("can't log in"), "{}", note.content);

        let key = &k.args["signingKey"];
        assert_eq!(key.default.as_deref(), Some(""));
        assert_eq!(key.pattern.as_deref(), Some("^[A-Za-z0-9@.+/=: -]*$"));
    }

    #[test]
    fn nix_is_an_alias_for_the_published_kit() {
        assert_eq!(
            alias("nix"),
            Some("ghcr.io/pelotech/smolbento/kits/nix:latest")
        );
        assert_eq!(alias("./nix"), None);
        assert_eq!(alias("docker"), None);
    }

    #[test]
    fn an_alias_is_checked_as_its_registry_reference() {
        let t = test_env(&[("SMOLBENTO_KIT_ALLOWED_SOURCES", r#"["docker.io/"]"#)]);
        let err = load(&t.ctx, "nix").unwrap_err().to_string();
        assert!(
            err.contains("ghcr.io/pelotech/smolbento/kits/nix:latest")
                && err.contains("kit.allowedSources"),
            "{err}"
        );
        assert!(
            t.calls().is_empty(),
            "refused before any pull: {:?}",
            t.calls()
        );
        // With the default sources, the alias names the published kit.
        assert_eq!(kit_name(&test_env(&[]).ctx, "nix").unwrap(), "nix");
    }

    #[test]
    fn a_nix_directory_doesnt_shadow_the_alias() {
        let t = test_env(&[
            ("SMOLBENTO_KIT_ALLOW_LOCAL_KITS", "true"),
            ("SMOLBENTO_KIT_ALLOWED_SOURCES", r#"["docker.io/"]"#),
        ]);
        let dir = t.ctx.cwd.join("nix");
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("spec.yaml"), V2).unwrap();
        assert_eq!(load(&t.ctx, "./nix").unwrap().name, "my-kit");
        let err = load(&t.ctx, "nix").unwrap_err().to_string();
        assert!(
            err.contains("ghcr.io/pelotech/smolbento/kits/nix:latest"),
            "{err}"
        );
    }

    #[test]
    fn a_docker_directory_is_still_reachable_as_a_path() {
        let t = allow_local();
        let dir = t.ctx.cwd.join("docker");
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("spec.yaml"), V2).unwrap();
        let k = load(&t.ctx, "./docker").unwrap();
        assert_eq!(k.name, "my-kit");
        assert_eq!(k.source, Source::Local(dir.canonicalize().unwrap()));
        assert!(k.v2);
        // The bare word stays the shipped kit, even with a `docker` directory in the cwd.
        assert_eq!(
            load(&t.ctx, "docker").unwrap().source,
            Source::Builtin("docker")
        );
    }

    #[test]
    fn a_refused_local_source_fails_before_any_runner_call() {
        let t = test_env(&[("SMOLBENTO_KIT_ALLOW_LOCAL_KITS", "false")]);
        let dir = t.ctx.cwd.join("kit");
        fs::create_dir(&dir).unwrap();
        fs::write(
            dir.join("k.yaml"),
            "# syntax=docker/sandbox-kit:3\nschemaVersion: \"3\"\nkind: mixin\n",
        )
        .unwrap();
        let e = load(&t.ctx, "./kit").unwrap_err();
        assert!(
            format!("{e:#}").contains("local kits are disabled"),
            "{e:#}"
        );
        assert!(t.calls().is_empty());
    }

    #[test]
    fn trust_is_checked_before_the_directory_is_classified() {
        let t = test_env(&[("SMOLBENTO_KIT_ALLOW_LOCAL_KITS", "false")]);
        fs::create_dir(t.ctx.cwd.join("empty")).unwrap();
        let e = load(&t.ctx, "./empty").unwrap_err();
        assert!(
            format!("{e:#}").contains("local kits are disabled"),
            "{e:#}"
        );
    }

    /// A directory `twin-kit` with two v3 descriptors.
    fn twin_kit(t: &TestEnv) -> PathBuf {
        let dir = t.ctx.cwd.join("twin-kit");
        fs::create_dir(&dir).unwrap();
        for n in ["a.yaml", "b.yaml"] {
            fs::write(dir.join(n), "# syntax=docker/sandbox-kit:3\nkind: mixin\n").unwrap();
        }
        dir.canonicalize().unwrap()
    }

    #[test]
    fn several_descriptors_are_an_error_for_a_directory_and_for_a_file() {
        for r in ["./twin-kit", "./twin-kit/a.yaml"] {
            let t = allow_local();
            let dir = twin_kit(&t);
            let m = format!("{:#}", load(&t.ctx, r).unwrap_err());
            assert!(
                m.contains("several kit descriptors") && m.contains(&dir.display().to_string()),
                "{m}"
            );
            assert!(t.calls().is_empty(), "{r}");
        }
    }

    #[test]
    fn a_descriptor_may_start_with_a_bom() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("k.yaml");
        fs::write(&f, "\u{feff}# syntax=docker/sandbox-kit:3\nkind: mixin\n").unwrap();
        assert!(is_descriptor(&f));
    }

    /// sbx goes by `schemaVersion`, whatever the file is called and without the syntax line.
    #[test]
    fn schema_version_3_makes_a_descriptor_without_the_syntax_line() {
        let d = tempfile::tempdir().unwrap();
        let file = |name: &str, text: &str| {
            let f = d.path().join(name);
            fs::write(&f, text).unwrap();
            f
        };
        let v3 = "schemaVersion: \"3\"\nkind: mixin\ncapabilities: []\n";
        assert!(is_descriptor(&file("spec.yaml", v3)));
        assert!(is_descriptor(&file("kit.yml", v3)));
        assert!(is_descriptor(&file("n.yaml", "schemaVersion: 3\n")));
        assert!(!is_descriptor(&file("v2.yaml", V2)));
        assert!(!is_descriptor(&file("other.yaml", "services: {}\n")));
        assert!(!is_descriptor(&file("broken.yaml", "schemaVersion: [\n")));
        assert!(!is_descriptor(&file("kit.txt", v3)));
    }

    #[test]
    fn the_descriptor_is_the_one_v3_yaml_in_the_directory() {
        let v3 = "# syntax=docker/sandbox-kit:3\nschemaVersion: \"3\"\nkind: mixin\n";
        let kit = tempfile::tempdir().unwrap();
        fs::write(kit.path().join("claude-mixin.yaml"), v3).unwrap();
        fs::write(kit.path().join("other.yaml"), "a: 1\n").unwrap();
        assert_eq!(descriptor(kit.path()).unwrap(), "claude-mixin.yaml");

        let none = tempfile::tempdir().unwrap();
        fs::write(none.path().join("kit.yaml"), "kind: mixin\n").unwrap();
        let err = descriptor(none.path()).unwrap_err().to_string();
        assert!(err.contains(&none.path().display().to_string()), "{err}");
        assert!(err.contains("schemaVersion: \"3\""), "{err}");

        fs::write(kit.path().join("second.yml"), v3).unwrap();
        let err = descriptor(kit.path()).unwrap_err().to_string();
        assert!(err.contains(&kit.path().display().to_string()), "{err}");
        assert!(
            err.contains("claude-mixin.yaml") && err.contains("second.yml"),
            "{err}"
        );
    }

    /// A kit file that doesn't parse can't be told to be v3: say what is wrong with it.
    #[test]
    fn a_directory_whose_only_yaml_is_broken_reports_the_yaml_error() {
        let t = allow_local();
        let dir = t.ctx.cwd.join("kit");
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("kit.yaml"), "schemaVersion: \"3\"\nkind: [\n").unwrap();
        let e = format!("{:#}", load(&t.ctx, "./kit").unwrap_err());
        assert!(e.contains("kit.yaml isn't valid YAML"), "{e}");
        assert!(t.calls().is_empty(), "nothing is built");
        // A `spec.yaml` could be either version: its error names neither.
        fs::rename(dir.join("kit.yaml"), dir.join("spec.yaml")).unwrap();
        for e in [load(&t.ctx, "./kit").err(), kit_name(&t.ctx, "./kit").err()] {
            let e = format!("{:#}", e.unwrap());
            assert!(e.contains("spec.yaml isn't valid YAML"), "{e}");
            assert!(!e.contains("v2"), "{e}");
        }
    }

    /// A v3 kit in a file called `spec.yaml` is built, not read as v2.
    #[test]
    fn a_spec_yaml_with_schema_version_3_is_built() {
        let t = allow_local();
        v3_kit(
            &t,
            "kit",
            r#"{"schemaVersion":"3","kind":"mixin","name":"m"}"#,
            &[],
        );
        let dir = t.ctx.cwd.join("kit");
        fs::remove_file(dir.join("kit.yaml")).unwrap();
        fs::write(
            dir.join("spec.yaml"),
            "schemaVersion: \"3\"\nkind: mixin\ncapabilities: []\n",
        )
        .unwrap();
        let k = load(&t.ctx, "./kit").unwrap();
        assert_eq!(k.source, Source::Local(dir.canonicalize().unwrap()));
        assert!(!k.v2);
        assert_eq!(kit_name(&t.ctx, "./kit").unwrap(), k.name);
        // A v2 `spec.yaml` is still v2.
        fs::write(dir.join("spec.yaml"), V2).unwrap();
        let k = load(&t.ctx, "./kit").unwrap();
        assert_eq!(k.source, Source::Local(dir.canonicalize().unwrap()));
        assert!(k.v2);
    }

    #[test]
    fn a_descriptor_file_builds_its_parent_directory() {
        use crate::kits::registry::fixtures::oci_layout;
        let t = allow_local();
        let dir = t.ctx.cwd.join("kit");
        fs::create_dir(&dir).unwrap();
        fs::write(
            dir.join("m.yaml"),
            "# syntax=docker/sandbox-kit:3\nschemaVersion: \"3\"\nkind: mixin\n",
        )
        .unwrap();
        // What `docker buildx --output type=oci` hands back, as a tar of the layout.
        let out = tempfile::tempdir().unwrap();
        oci_layout(
            out.path(),
            Some(r#"{"schemaVersion":"3","kind":"mixin","name":"m"}"#),
            &[],
            "{}",
        );
        let mut b = tar::Builder::new(Vec::new());
        b.append_dir_all(".", out.path()).unwrap();
        let fake = t.runner();
        fake.ok(
            &["machine", "status"],
            &machine_json(
                "sbx-_builder",
                "running",
                &[("sbx.name", "_builder"), ("sbx.docker", "true")],
            ),
        )
        .download(&b.into_inner().unwrap());
        let k = load(&t.ctx, "./kit/m.yaml").unwrap();
        // The source is the parent directory, the build context buildx was given.
        assert_eq!(k.source, Source::Local(dir.canonicalize().unwrap()));
        assert!(!k.v2);
        // `kit_name` agrees without building, for the file and for its directory.
        let builds = fake.call_lines().len();
        assert_eq!(kit_name(&t.ctx, "./kit/m.yaml").unwrap(), k.name);
        assert_eq!(kit_name(&t.ctx, "./kit").unwrap(), k.name);
        assert_eq!(fake.call_lines().len(), builds);
        let lines = fake.call_lines();
        assert!(
            lines.iter().any(|l| l.contains(" upload-folder ")),
            "{lines:?}"
        );
    }

    #[test]
    fn fetch_tells_what_it_fetches_and_whether_the_cache_had_it() {
        let t = allow_local();
        v3_kit(
            &t,
            "kit",
            r#"{"schemaVersion":"3","kind":"mixin","name":"m"}"#,
            &[],
        );
        let fetched = |reference: &str| {
            let mut seen = Vec::new();
            let (_, cached) = fetch(
                &t.ctx,
                reference,
                Pull::Daily,
                None,
                Position::Kit,
                &mut |f| seen.push(f),
            )
            .unwrap();
            (seen, cached)
        };
        assert_eq!(fetched("./kit"), (vec![Fetch::Build], false));
        // The same build output again.
        assert_eq!(fetched("./kit"), (vec![Fetch::Build], true));
        // Shipped and v2 kits need neither.
        assert_eq!(fetched("docker"), (vec![], true));
        let v2 = format!(
            "{}/tests/fixtures/kits/v2/tool-mixin",
            env!("CARGO_MANIFEST_DIR")
        );
        assert_eq!(fetched(&v2), (vec![], true));
    }

    #[test]
    fn a_missing_path_and_a_non_kit_directory_are_errors() {
        let t = allow_local();
        let e = load(&t.ctx, "./nope").unwrap_err();
        assert!(
            format!("{e:#}").contains("kit path ./nope doesn't exist"),
            "{e:#}"
        );
        fs::create_dir(t.ctx.cwd.join("empty")).unwrap();
        let e = load(&t.ctx, "./empty").unwrap_err();
        assert!(
            format!("{e:#}").contains("no spec.yaml or kit descriptor"),
            "{e:#}"
        );
    }

    #[test]
    fn kit_name_agrees_with_load_for_local_kits() {
        let t = allow_local();
        let named = t.ctx.cwd.join("named-dir");
        fs::create_dir(&named).unwrap();
        fs::write(
            named.join("spec.yaml"),
            "schemaVersion: \"2\"\nkind: mixin\nname: given\n",
        )
        .unwrap();
        let unnamed = t.ctx.cwd.join("unnamed-dir");
        fs::create_dir(&unnamed).unwrap();
        fs::write(
            unnamed.join("spec.yaml"),
            "schemaVersion: \"2\"\nkind: mixin\n",
        )
        .unwrap();
        let sf = t.ctx.cwd.join("sf");
        fs::create_dir(&sf).unwrap();
        fs::write(sf.join("Smolfile"), "image = \"alpine\"\n").unwrap();
        fs::write(t.ctx.cwd.join("dev.smolfile"), "image = \"alpine\"\n").unwrap();
        for (r, want) in [
            ("./named-dir", "given"),
            ("./unnamed-dir", "unnamed-dir"),
            ("./sf/Smolfile", "sf"),
            ("./dev.smolfile", "dev"),
        ] {
            assert_eq!(load(&t.ctx, r).unwrap().name, want, "{r}");
            assert_eq!(kit_name(&t.ctx, r).unwrap(), want, "{r}");
        }
        assert!(t.calls().is_empty());
    }

    #[test]
    fn where_a_kit_goes_an_existing_directory_is_read_without_dot_slash() {
        // sbx 0.53: `--kit`, `kit validate` and `kit inspect` read `mykit` and `sandbox/mykit`
        // as the directories they name; with no such directory they are what they look like.
        let t = allow_local();
        for dir in ["mykit", "sandbox/v2kit"] {
            fs::create_dir_all(t.ctx.cwd.join(dir)).unwrap();
            fs::write(t.ctx.cwd.join(dir).join("spec.yaml"), V2).unwrap();
            assert_eq!(load(&t.ctx, dir).unwrap().name, "my-kit", "{dir}");
        }
        let want = "kit reference \"alpine\": not a local path and does not look like a registry \
                    reference";
        assert_eq!(load(&t.ctx, "alpine").unwrap_err().to_string(), want);
        assert!(t.calls().is_empty());
    }

    /// An empty reference names no kit: it isn't the current directory (`cwd.join("")`), even
    /// though that exists. `--kit ""` and anything else that hands one over is refused.
    #[test]
    fn an_empty_kit_reference_is_refused() {
        let t = allow_local();
        fs::write(t.ctx.cwd.join("spec.yaml"), V2).unwrap();
        assert_eq!(
            load(&t.ctx, "").unwrap_err().to_string(),
            "an empty kit reference names no kit"
        );
        assert!(t.calls().is_empty());
    }

    #[test]
    fn where_the_agent_goes_a_bare_name_is_not_a_directory() {
        // sbx 0.53: `create mykit` is an unknown agent and `create sandbox/v2kit` a registry
        // kit, even with those directories present.
        let t = allow_local();
        fs::create_dir(t.ctx.cwd.join("mykit")).unwrap();
        fs::write(t.ctx.cwd.join("mykit/spec.yaml"), V2).unwrap();
        let e = kit_name(&t.ctx, "mykit").unwrap_err().to_string();
        assert!(e.contains("not a local path"), "{e}");
        let e = fetch(
            &t.ctx,
            "mykit",
            Pull::Daily,
            None,
            Position::Agent,
            &mut |_| {},
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("not a local path"), "{e}");
    }

    #[test]
    fn kit_name_agrees_with_a_pulled_registry_kit() {
        use crate::kits::registry::{fixtures::oci_layout, read_layout};
        let t = test_env(&[]);
        let r = "docker.io/acme/my-kit:1";
        let out = tempfile::tempdir().unwrap();
        oci_layout(
            out.path(),
            Some(r#"{"schemaVersion":"3","kind":"workload","name":"other"}"#),
            &[],
            "{}",
        );
        // `pull` reads its layout with the ref as the source.
        let pulled = read_layout(out.path(), Source::Registry(r.into())).unwrap();
        assert_eq!(kit_name(&t.ctx, r).unwrap(), pulled.name);
        assert_eq!(pulled.name, "my-kit");
    }

    #[test]
    fn a_disallowed_registry_ref_is_refused_before_pulling() {
        let t = test_env(&[("SMOLBENTO_KIT_ALLOWED_SOURCES", r#"["ghcr.io/ok/"]"#)]);
        let e = load(&t.ctx, "evil.example/x/y:1").unwrap_err();
        assert!(format!("{e:#}").contains("not in your allowlist"), "{e:#}");
    }

    /// A published v2 workload, like a local one, launches its image's own command.
    #[test]
    fn a_published_v2_workload_without_a_command_launches_its_image() {
        let t = test_env(&[]);
        registry::fixtures::cached_image(
            &t.ctx.paths.kit_cache(),
            "img:1",
            r#"{"config":{"Entrypoint":["/bin/agent"],"Cmd":["--x"]}}"#,
        );
        let mut kit = Kit {
            v2: true,
            content: Content::Image("img:1".into()),
            ..Kit::new(
                "bare",
                Kind::Workload,
                Source::Registry("ex.io/k/bare:1".into()),
            )
        };
        check_launchable(&t.ctx, &mut kit, None).unwrap();
        assert_eq!(
            kit.command,
            Some(vec!["/bin/agent".to_string(), "--x".to_string()])
        );
    }
}
