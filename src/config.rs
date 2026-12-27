//! Where smolbento keeps its files, and its settings (`bento settings`).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paths {
    pub config: PathBuf,
    pub cache: PathBuf,
    pub data: PathBuf,
}

impl Paths {
    pub fn mcp_file(&self) -> PathBuf {
        self.config.join("mcp.toml")
    }

    pub fn policy_file(&self) -> PathBuf {
        self.config.join("policy.toml")
    }

    pub fn secrets_file(&self) -> PathBuf {
        self.config.join("secrets.toml")
    }

    /// Fallback secret values where no keychain is usable (mode 0600).
    pub fn secret_values_file(&self) -> PathBuf {
        self.config.join("secret-values.toml")
    }

    /// `SMOLBENTO_*_DIR`, then XDG, then `~/.config` / `~/.cache` / `~/.local/share` (also on
    /// macOS).
    pub fn from_env(env: &BTreeMap<String, String>) -> Result<Paths> {
        let pick = |own: &str, xdg: &str, fallback: &str| -> Result<PathBuf> {
            // An empty value is as if unset; so is a relative XDG one (the XDG spec).
            // A relative one is from here: the unit namespace hashes it, and units start in `/`.
            if let Some(dir) = env.get(own).filter(|d| !d.is_empty()) {
                return std::path::absolute(dir).with_context(|| format!("{own}={dir}"));
            }
            if let Some(dir) = env.get(xdg).filter(|d| Path::new(d).is_absolute()) {
                return Ok(Path::new(dir).join("smolbento"));
            }
            let home = env.get("HOME").context("HOME is not set")?;
            Ok(Path::new(home).join(fallback).join("smolbento"))
        };
        Ok(Paths {
            config: pick("SMOLBENTO_CONFIG_DIR", "XDG_CONFIG_HOME", ".config")?,
            cache: pick("SMOLBENTO_CACHE_DIR", "XDG_CACHE_HOME", ".cache")?,
            data: pick("SMOLBENTO_DATA_DIR", "XDG_DATA_HOME", ".local/share")?,
        })
    }

    pub fn config_file(&self) -> PathBuf {
        self.config.join("config.toml")
    }

    pub fn sessions(&self) -> PathBuf {
        self.cache.join("sessions")
    }

    pub fn kit_cache(&self) -> PathBuf {
        self.cache.join("kits")
    }

    /// A hosted-egress sandbox's CA and front token (`egress::prepare`).
    pub fn egress(&self, sandbox: &str) -> PathBuf {
        self.data.join("egress").join(sandbox)
    }

    /// Managed directories of kit host mounts (`kits::host_mount::managed_dir`), kept after `rm`.
    pub fn kit_host_mounts(&self) -> PathBuf {
        self.data.join("kit-host-mounts")
    }

    /// The disks of kit volumes (`kits::volume`), kept after `rm` for the sandbox's name.
    pub fn volumes(&self) -> PathBuf {
        self.data.join("volumes")
    }

    /// The disks of each sandbox's Docker engine store (`kits::volume::plan_engine`), deleted with
    /// the sandbox.
    pub fn docker_stores(&self) -> PathBuf {
        self.data.join("docker-stores")
    }

    /// What the user approved for each environment file (`env::approval`), one file per sandbox
    /// name.
    pub fn env_records(&self) -> PathBuf {
        self.data.join("env")
    }

    /// The shared agent skills store (`bento skills`), one directory per skill.
    pub fn skills_store(&self) -> PathBuf {
        self.data.join("agent-skills")
    }

    /// Saved templates: `templates.json` and the `<id>.smolmachine` packs.
    pub fn templates(&self) -> PathBuf {
        self.data.join("templates")
    }

    /// Beside the store: `sources.json`, where repository-added skills came from.
    pub fn skills_metadata(&self) -> PathBuf {
        self.data.join("agent-skills-metadata")
    }
}

pub struct SettingDef {
    pub key: &'static str,
    pub env: &'static str,
    pub default: &'static str,
    pub help: &'static str,
}

impl SettingDef {
    /// A setting whose default is `true` or `false` takes only those.
    pub fn is_bool(&self) -> bool {
        matches!(self.default, "true" | "false")
    }
}

pub const SETTINGS: &[SettingDef] = &[
    SettingDef {
        key: "sandbox.autoName",
        env: "SMOLBENTO_SANDBOX_AUTO_NAME",
        default: "false",
        help: "When a default sandbox name belongs to another folder's sandbox, use the suggested name (agent-parent-folder) instead of refusing",
    },
    SettingDef {
        key: "sandbox.disk.dockerVolume",
        env: "SMOLBENTO_SANDBOX_DISK_DOCKER_VOLUME",
        default: "",
        help: "Disk for Docker's data (and image layers) in new sandboxes, e.g. 30g; empty keeps smolvm's default (20g)",
    },
    SettingDef {
        key: "docker.enabled",
        env: "SMOLBENTO_DOCKER",
        default: "true",
        help: "Use Docker-enabled agent images and run a private dockerd in each sandbox",
    },
    SettingDef {
        key: "docker.keepOnRecreate",
        env: "SMOLBENTO_DOCKER_KEEP_ON_RECREATE",
        default: "true",
        help: "Keep Docker's data on disks of the sandbox's own, which `recreate` keeps. A sandbox with them can't be forked. Applies to sandboxes created afterwards",
    },
    SettingDef {
        key: "smolvm.path",
        env: "SMOLBENTO_SMOLVM",
        default: "",
        help: "smolvm to run instead of the pinned release smolbento downloads (empty: the pinned one)",
    },
    SettingDef {
        key: "smolvm.home",
        env: "SMOLBENTO_SMOLVM_HOME",
        default: "",
        help: "Where smolbento keeps smolvm's state and the downloaded smolvm (empty: ~/.smolbento; \
               `-`: smolvm's own default state)",
    },
    SettingDef {
        key: "smolvm.image-cache-size",
        env: "SMOLBENTO_IMAGE_CACHE_SIZE",
        default: "40g",
        help: "Disk space for smolvm's ready-to-boot images, shared by new sandboxes so they skip the pull (least recently used go first beyond it)",
    },
    SettingDef {
        key: "clone.fetch-on-exit",
        env: "SMOLBENTO_CLONE_FETCH_ON_EXIT",
        default: "true",
        help: "After `run` in a clone sandbox, fetch the agent's commits into the sandbox-<name> remote",
    },
    SettingDef {
        key: "fork.enabled",
        env: "SMOLBENTO_FORK",
        default: "true",
        help: "Start clone and mountless sandboxes branchable so `bento fork` can copy them",
    },
    SettingDef {
        key: "kit.allowedSources",
        env: "SMOLBENTO_KIT_ALLOWED_SOURCES",
        default: "[\"docker.io/\",\"ghcr.io/pelotech/smolbento/\"]",
        help: "Registry prefixes kits may load from, as a JSON array (`[\"*\"]` = any)",
    },
    SettingDef {
        key: "kit.showWarnings",
        env: "SMOLBENTO_KIT_SHOW_WARNINGS",
        default: "false",
        help: "Show what smolbento skips or ignores of a kit's optional parts (also with -D)",
    },
    SettingDef {
        key: "kit.allowLocalKits",
        env: "SMOLBENTO_KIT_ALLOW_LOCAL_KITS",
        default: "true",
        help: "Allow kits from local directories and Smolfiles",
    },
    SettingDef {
        key: "kit.requireSignature",
        env: "SMOLBENTO_KIT_REQUIRE_SIGNATURE",
        default: "false",
        help: "Require a valid signature from a trusted signer (kit.trustedSigners) before loading a registry kit; local kits are then refused",
    },
    SettingDef {
        key: "kit.trustedSigners",
        env: "SMOLBENTO_KIT_TRUSTED_SIGNERS",
        default: r#"[{"identityRegexp":"^.*@docker\\.com$","issuer":"https://accounts.google.com"},{"identity":"https://github.com/pelotech/smolbento/.github/workflows/release-please.yaml@refs/heads/main","issuer":"https://token.actions.githubusercontent.com"}]"#,
        help: "JSON array of trusted signer policies (key-based {\"key\":path} or keyless {\"issuer\":...,\"identity\":...}, each also as ...Regexp). Defaults to Docker identities (*@docker.com via https://accounts.google.com) and smolbento's own kit releases (its release workflow via GitHub Actions)",
    },
    SettingDef {
        key: "kit.ignoreTransparencyLog",
        env: "SMOLBENTO_KIT_IGNORE_TRANSPARENCY_LOG",
        default: "false",
        help: "Verify keyless kit signatures without requiring a Rekor transparency-log entry",
    },
    SettingDef {
        key: "clipboard.enabled",
        env: "SMOLBENTO_CLIPBOARD_ENABLED",
        default: "true",
        help: "Allow sandboxes whose kit asks to (clipboard@1, as the clipboard kit does) to read and write the host clipboard (pbcopy, pbpaste, xclip and the like in the sandbox)",
    },
    SettingDef {
        key: "clipboard.always",
        env: "SMOLBENTO_CLIPBOARD_ALWAYS",
        default: "false",
        help: "Let every sandbox read and write the host clipboard, also one whose kit doesn't ask to (clipboard@1). Needs clipboard.enabled.",
    },
    SettingDef {
        key: "browser.enabled",
        env: "SMOLBENTO_BROWSER_ENABLED",
        default: "true",
        help: "Allow sandboxed processes to open URLs in the host browser. Disabling it also prevents in-sandbox OAuth logins that redirect to localhost.",
    },
    SettingDef {
        key: "browser.always",
        env: "SMOLBENTO_BROWSER_ALWAYS",
        default: "false",
        help: "Let every sandbox open URLs in the host browser, also one whose kit doesn't ask to (open-url@1). Needs browser.enabled.",
    },
    SettingDef {
        key: "mounts.allowSensitiveState",
        env: "SMOLBENTO_MOUNTS_ALLOW_SENSITIVE_STATE",
        default: "false",
        help: "Allow new sandboxes to mount folders that overlap smolbento's own config, data, cache or smolvm state, read-only mounts included",
    },
    SettingDef {
        key: "network.egress",
        env: "SMOLBENTO_NETWORK_EGRESS",
        default: "hosted",
        help: "Who handles a sandbox's egress: hosted or smolvm. Some sandboxes fall back to smolvm; see Hosted egress in docs/network-and-secrets.md.",
    },
    SettingDef {
        key: "ssh.agentForwardingEnabled",
        env: "SMOLBENTO_SSH_AGENT_FORWARDING",
        default: "true",
        help: "Allow sandboxes to list SSH agent keys and sign, but not add, remove or lock keys. Disabling blocks new agent connections; existing connections remain active.",
    },
    SettingDef {
        key: "ssh.agentSocketPath",
        env: "SMOLBENTO_SSH_AGENT_SOCKET",
        default: "",
        help: "Optional fixed host SSH agent socket path. Empty uses each client's current SSH_AUTH_SOCK.",
    },
    SettingDef {
        key: "ssh.knownHostsFile",
        env: "SMOLBENTO_SSH_KNOWN_HOSTS_FILE",
        default: "~/.ssh/known_hosts",
        help: "known_hosts file whose host keys decide which servers an ssh-agent@1 `authenticate` list admits. Read at each login.",
    },
    SettingDef {
        key: "env.rememberHostCommands",
        env: "SMOLBENTO_ENV_REMEMBER_HOST_COMMANDS",
        default: "false",
        help: "Let an approval of an environment's host commands stand until the commands change, instead of asking on every run.",
    },
    SettingDef {
        key: "skills.defaultMode",
        env: "SMOLBENTO_SKILLS_DEFAULT_MODE",
        default: "readonly",
        help: "Default for an omitted --skills: off, readonly or readwrite",
    },
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Env,
    File,
    Default,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct File {
    #[serde(default)]
    settings: BTreeMap<String, String>,
}

pub struct Settings {
    path: PathBuf,
    file: File,
    env: BTreeMap<String, String>,
}

impl Settings {
    /// A config file that can't be read or parsed doesn't stop loading: the settings fall back to
    /// env and defaults, and the error comes back so callers can report it (`bento diagnose`) or
    /// refuse to go on.
    pub fn load(paths: &Paths, env: BTreeMap<String, String>) -> (Settings, Option<String>) {
        let path = paths.config_file();
        let (file, error) = match fs::read_to_string(&path) {
            Ok(text) => match toml::from_str(&text) {
                Ok(file) => (file, unknown_section(&text)),
                Err(e) => (File::default(), Some(e.to_string().trim_end().to_string())),
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (File::default(), None),
            Err(e) => (File::default(), Some(e.to_string())),
        };
        (Settings { path, file, env }, error)
    }

    pub fn def(key: &str) -> Result<&'static SettingDef> {
        SETTINGS
            .iter()
            .find(|d| d.key == key)
            .with_context(|| format!("unknown setting '{key}'\n  try: bento settings ls"))
    }

    /// The file's setting names that don't exist: typos, or settings of another version.
    pub fn unknown(&self) -> Vec<&str> {
        let keys = self.file.settings.keys().map(String::as_str);
        keys.filter(|k| Self::def(k).is_err()).collect()
    }

    /// Env var, then config file, then default.
    pub fn get(&self, key: &str) -> Result<(String, Source)> {
        let def = Self::def(key)?;
        if let Some(v) = self.env.get(def.env) {
            return Ok((v.clone(), Source::Env));
        }
        if let Some(v) = self.file.settings.get(key) {
            return Ok((v.clone(), Source::File));
        }
        Ok((def.default.to_string(), Source::Default))
    }

    pub fn value(&self, key: &str) -> Result<String> {
        Ok(self.get(key)?.0)
    }

    /// `smolvm.image-cache-size` in bytes.
    pub fn image_cache_bytes(&self) -> Result<u64> {
        parse_cache_size(&self.value("smolvm.image-cache-size")?)
            .context("setting smolvm.image-cache-size")
    }

    pub fn bool(&self, key: &str) -> Result<bool> {
        parse_bool(&self.value(key)?).with_context(|| format!("setting {key}"))
    }

    pub fn set(&mut self, key: &str, value: &str) -> Result<()> {
        let def = Self::def(key)?;
        if def.is_bool() {
            parse_bool(value)?;
        }
        if key == "kit.allowedSources" {
            crate::kits::trust::parse_allowed_sources(value)?;
        }
        if key == "kit.trustedSigners" {
            crate::kits::trust::signers::parse(value, false)?;
        }
        if key == "smolvm.image-cache-size" {
            parse_cache_size(value)?;
        }
        if key == "sandbox.disk.dockerVolume" && !value.is_empty() {
            crate::util::size_gib(value, key)?;
        }
        if key == "network.egress" {
            crate::egress::parse(value)?;
        }
        if key == "skills.defaultMode" {
            crate::skills::Mode::parse(value)?;
        }
        self.change(|f| {
            f.settings.insert(key.to_string(), value.to_string());
        })
    }

    pub fn unset(&mut self, key: &str) -> Result<()> {
        Self::def(key)?;
        self.change(|f| {
            f.settings.remove(key);
        })
    }

    /// Changes the file as it is now, under its lock: what another command set since this one
    /// loaded stays. A file that doesn't parse is replaced, as `load` reads it: `settings` is how
    /// a broken config.toml gets fixed, while other commands refuse to run.
    fn change(&mut self, f: impl FnOnce(&mut File)) -> Result<()> {
        let _lock = lock(&self.path)?;
        let mut file: File = load_toml(&self.path).unwrap_or_default();
        f(&mut file);
        save_toml(&self.path, &file)?;
        self.file = file;
        Ok(())
    }
}

/// What is wrong with a config.toml that has more than `[settings]`, such as a setting under
/// `[kit]`: it would be ignored, a safety setting too.
fn unknown_section(text: &str) -> Option<String> {
    let table: toml::Table = toml::from_str(text).ok()?;
    let name = table.keys().find(|k| *k != "settings")?;
    Some(format!(
        "unknown section or name '{name}': settings go under [settings], as \
         \"docker.enabled\" = \"false\""
    ))
}

fn parse_cache_size(value: &str) -> Result<u64> {
    match crate::util::parse_size(value, "cache size")? {
        0 => bail!("the image cache size must be more than 0"),
        n => Ok(n),
    }
}

/// A TOML config file, or the default when there's none.
pub fn load_toml<T: Default + DeserializeOwned>(path: &Path) -> Result<T> {
    match fs::read_to_string(path) {
        Ok(text) => toml::from_str(&text).with_context(|| format!("parsing {}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(T::default()),
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}

/// Loads a JSON file, or the default when it is missing.
pub fn load_json<T: Default + DeserializeOwned>(path: &Path) -> Result<T> {
    match fs::read_to_string(path) {
        Ok(text) => {
            serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display()))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(T::default()),
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}

/// Saves a TOML config file atomically, writing through a symlink at `path`.
pub fn save_toml<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    write_atomic(
        path,
        toml::to_string(value)?.as_bytes(),
        None,
        Symlink::Follow,
    )
}

/// Loads, changes and saves a TOML file holding its lock (`lock`), so concurrent bento commands
/// don't drop each other's changes. Saved only when `f` changed it.
pub fn update_toml<T, R>(path: &Path, f: impl FnOnce(&mut T) -> Result<R>) -> Result<R>
where
    T: Default + DeserializeOwned + Serialize,
{
    let _lock = lock(path)?;
    let mut value: T = load_toml(path)?;
    let before = toml::to_string(&value)?;
    let r = f(&mut value)?;
    if toml::to_string(&value)? != before {
        save_toml(path, &value)?;
    }
    Ok(r)
}

/// An exclusive lock for changing `path`, across processes and threads, held until the file is
/// dropped. Not reentrant: taking it again while holding it hangs. On a sibling `<path>.lock`:
/// `write_atomic` replaces `path` itself, so a lock on it would be on the old file.
pub fn lock(path: &Path) -> Result<fs::File> {
    let f = lock_file(path)?;
    f.lock()
        .with_context(|| format!("locking {}", path.display()))?;
    Ok(f)
}

/// `lock` without waiting: `None` while someone else holds it.
pub fn try_lock(path: &Path) -> Result<Option<fs::File>> {
    let f = lock_file(path)?;
    match f.try_lock() {
        Ok(()) => Ok(Some(f)),
        Err(fs::TryLockError::WouldBlock) => Ok(None),
        Err(fs::TryLockError::Error(e)) => {
            Err(e).with_context(|| format!("locking {}", path.display()))
        }
    }
}

fn lock_file(path: &Path) -> Result<fs::File> {
    let mut name = path.as_os_str().to_owned();
    name.push(".lock");
    let lock = PathBuf::from(name);
    if let Some(dir) = lock.parent() {
        fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    }
    fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&lock)
        .with_context(|| format!("opening {}", lock.display()))
}

/// What `write_atomic` does when `path` is a symlink.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Symlink {
    /// Write the file the link points to (dotfiles managed with stow and the like).
    Follow,
    /// Replace the link with a regular file.
    Replace,
}

/// Replaces `path` with `bytes` atomically: readers see the old file or the new one, never a
/// partial write. The bytes go to a temp file in the same directory, created exclusively under a
/// random name `.<base>.<random>.tmp` (so a file or symlink planted there is never followed), with
/// `mode` (or else the mode of the file it replaces) set before anything is written; it's synced,
/// then renamed over the target. The temp file is removed on any error, and stale ones left by
/// killed writers are cleaned up (they may hold secret values). `links` says whether a symlink at
/// `path` is written through (config files a user may keep in a dotfiles repo) or replaced
/// (secret values: never written through a link).
pub fn write_atomic(path: &Path, bytes: &[u8], mode: Option<u32>, links: Symlink) -> Result<()> {
    use std::io::Write;

    let target = write_target(path, links)?;
    let dir = match target.parent() {
        Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
        _ => PathBuf::from("."),
    };
    fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    let mode = mode.or_else(|| existing_mode(&target));
    let prefix = format!(
        ".{}.",
        target.file_name().unwrap_or_default().to_string_lossy()
    );
    remove_stale_temp_files(&dir, &prefix);
    let mut builder = tempfile::Builder::new();
    builder.prefix(&prefix).suffix(TEMP_SUFFIX);
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(mode.unwrap_or(0o666)));
    }
    (|| -> std::io::Result<()> {
        // Dropping `tmp` on an error removes it.
        let mut tmp = builder.tempfile_in(&dir)?;
        // The create mode is filtered by the umask; set it exactly.
        if let Some(m) = mode {
            use std::os::unix::fs::PermissionsExt;
            tmp.as_file()
                .set_permissions(fs::Permissions::from_mode(m))?;
        }
        tmp.write_all(bytes)?;
        crate::util::sync(tmp.as_file())?;
        tmp.persist(&target).map_err(|e| e.error)?;
        Ok(())
    })()
    .with_context(|| format!("writing {}", path.display()))?;
    // Make the rename itself durable; best effort (and not possible on every platform).
    if let Ok(d) = fs::File::open(&dir) {
        let _ = crate::util::sync(&d);
    }
    Ok(())
}

const TEMP_SUFFIX: &str = ".tmp";

/// Where to write for `path`: the file a symlink points to when following links. A dangling
/// link resolves to where it points, so the file is created there.
fn write_target(path: &Path, links: Symlink) -> Result<PathBuf> {
    let is_link = fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink());
    if links == Symlink::Replace || !is_link {
        return Ok(path.to_path_buf());
    }
    if let Ok(real) = fs::canonicalize(path) {
        return Ok(real);
    }
    let next =
        fs::read_link(path).with_context(|| format!("reading the link {}", path.display()))?;
    let target = match path.parent() {
        Some(dir) => dir.join(next),
        None => next,
    };
    // A chain of dangling links or a loop: don't replace a link in the middle with a file.
    if fs::symlink_metadata(&target).is_ok() {
        bail!(
            "can't write {}: its symlink doesn't lead to a file",
            path.display()
        );
    }
    Ok(target)
}

/// Temp files `write_atomic` left for this file when a writer was killed mid-write (older than
/// 10 minutes, so not one still being written). Best effort: errors are ignored.
fn remove_stale_temp_files(dir: &Path, prefix: &str) {
    const STALE: std::time::Duration = std::time::Duration::from_secs(600);
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let ours = entry
            .file_name()
            .to_str()
            .is_some_and(|n| n.starts_with(prefix) && n.ends_with(TEMP_SUFFIX));
        let old = || {
            entry
                .metadata()
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.elapsed().ok())
                .is_some_and(|age| age > STALE)
        };
        if ours && old() {
            let _ = fs::remove_file(entry.path());
        }
    }
}

fn existing_mode(path: &Path) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    fs::symlink_metadata(path)
        .ok()
        .filter(|m| m.is_file())
        .map(|m| m.permissions().mode() & 0o7777)
}

/// Paths under a new temp dir, for tests.
#[cfg(test)]
pub(crate) fn test_paths() -> (tempfile::TempDir, Paths) {
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths {
        config: dir.path().to_path_buf(),
        cache: dir.path().join("c"),
        data: dir.path().join("d"),
    };
    (dir, paths)
}

pub(crate) fn parse_bool(v: &str) -> Result<bool> {
    match v.to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Ok(true),
        "false" | "0" | "no" | "off" => Ok(false),
        _ => bail!("'{v}' is not a boolean (use true or false)"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    /// Concurrent bento commands each load, change and save: none may drop another's change.
    #[test]
    fn concurrent_updates_keep_every_change() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("n.toml");
        let threads: Vec<_> = (0..8)
            .map(|i| {
                let path = path.clone();
                std::thread::spawn(move || {
                    update_toml(&path, |m: &mut BTreeMap<String, u32>| {
                        // Widen the window between the load and the save.
                        std::thread::sleep(std::time::Duration::from_millis(5));
                        m.insert(format!("k{i}"), i);
                        Ok(())
                    })
                    .unwrap();
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        let m: BTreeMap<String, u32> = load_toml(&path).unwrap();
        assert_eq!(m.len(), 8, "{m:?}");
    }

    #[test]
    fn an_update_that_changes_nothing_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("n.toml");
        update_toml(&path, |_: &mut BTreeMap<String, u32>| Ok(())).unwrap();
        assert!(!path.exists());
    }

    fn entries(dir: &Path) -> Vec<String> {
        let mut v: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    }

    #[test]
    fn a_bad_trusted_signer_list_is_refused_and_not_saved() {
        let dir = tempfile::tempdir().unwrap();
        let e = env(&[
            ("SMOLBENTO_CONFIG_DIR", dir.path().to_str().unwrap()),
            ("SMOLBENTO_CACHE_DIR", "/k"),
            ("SMOLBENTO_DATA_DIR", "/d"),
        ]);
        let paths = Paths::from_env(&e).unwrap();
        let mut s = Settings::load(&paths, e).0;
        let e = s
            .set("kit.trustedSigners", r#"[{"issuer":"https://i"}]"#)
            .unwrap_err();
        assert_eq!(
            e.to_string(),
            r#"keyless signer must set "identity" or "identityRegexp""#
        );
        assert!(s.value("kit.trustedSigners").unwrap().contains("docker"));
        s.set("kit.trustedSigners", r#"[{"key":"/k.pub"}]"#)
            .unwrap();
        assert_eq!(
            s.value("kit.trustedSigners").unwrap(),
            r#"[{"key":"/k.pub"}]"#
        );
    }

    #[test]
    fn write_atomic_can_write_through_a_symlink() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let real_dir = dir.path().join("dotfiles");
        fs::create_dir(&real_dir).unwrap();
        let real = real_dir.join("policy.toml");
        fs::write(&real, "old").unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o640)).unwrap();
        let link_dir = dir.path().join("cfg");
        fs::create_dir(&link_dir).unwrap();
        let link = link_dir.join("policy.toml");
        std::os::unix::fs::symlink("../dotfiles/policy.toml", &link).unwrap();
        write_atomic(&link, b"new", None, Symlink::Follow).unwrap();
        assert!(
            fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read_to_string(&real).unwrap(), "new");
        let mode = fs::metadata(&real).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o640);
        assert_eq!(entries(&real_dir), ["policy.toml"]);
        assert_eq!(entries(&link_dir), ["policy.toml"]);
        // A dangling link: the file is created where it points.
        fs::remove_file(&real).unwrap();
        write_atomic(&link, b"again", None, Symlink::Follow).unwrap();
        assert_eq!(fs::read_to_string(&real).unwrap(), "again");
        // A chain of dangling links, and a loop: refused, and no link is replaced.
        let middle = link_dir.join("middle");
        let chained = link_dir.join("chained.toml");
        std::os::unix::fs::symlink("missing", &middle).unwrap();
        std::os::unix::fs::symlink("middle", &chained).unwrap();
        let looped = link_dir.join("loop.toml");
        std::os::unix::fs::symlink("loop.toml", &looped).unwrap();
        for p in [&chained, &looped] {
            let err = write_atomic(p, b"x", None, Symlink::Follow).unwrap_err();
            assert!(err.to_string().contains("doesn't lead to a file"), "{err}");
        }
        assert!(
            fs::symlink_metadata(&middle)
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }

    #[test]
    fn write_atomic_removes_stale_temp_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f.toml");
        let old = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
        let stale = dir.path().join(".f.toml.a1b2c3.tmp");
        let fresh = dir.path().join(".f.toml.d4e5f6.tmp");
        let other = dir.path().join(".g.toml.a1b2c3.tmp");
        for p in [&stale, &fresh, &other] {
            fs::write(p, "x").unwrap();
        }
        for p in [&stale, &other] {
            fs::File::options()
                .write(true)
                .open(p)
                .unwrap()
                .set_modified(old)
                .unwrap();
        }
        write_atomic(&path, b"new", None, Symlink::Replace).unwrap();
        assert!(!stale.exists(), "stale temp file of a dead write");
        assert!(fresh.exists(), "may be another process mid-write");
        assert!(other.exists(), "another file's");
    }

    #[test]
    fn write_atomic_writes_with_the_mode_and_leaves_no_temp_file() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f.toml");
        write_atomic(&path, b"a = 1\n", Some(0o600), Symlink::Follow).unwrap();
        write_atomic(&path, b"a = 2\n", Some(0o600), Symlink::Follow).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "a = 2\n");
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        assert_eq!(entries(dir.path()), ["f.toml"]);
    }

    #[test]
    fn write_atomic_keeps_an_existing_files_mode_when_none_is_given() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f.toml");
        fs::write(&path, "old").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
        write_atomic(&path, b"new", None, Symlink::Replace).unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o640);
    }

    #[test]
    fn write_atomic_replaces_a_symlink_and_cleans_up_on_failure() {
        let dir = tempfile::tempdir().unwrap();
        let outside = dir.path().join("outside");
        fs::write(&outside, "keep").unwrap();
        let path = dir.path().join("f.toml");
        std::os::unix::fs::symlink(&outside, &path).unwrap();
        write_atomic(&path, b"new", None, Symlink::Replace).unwrap();
        assert_eq!(fs::read_to_string(&outside).unwrap(), "keep");
        assert!(
            !fs::symlink_metadata(&path)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        // Renaming a file over a non-empty directory fails: the temp file must not stay behind.
        let blocked = dir.path().join("blocked");
        fs::create_dir(&blocked).unwrap();
        fs::write(blocked.join("x"), "").unwrap();
        assert!(write_atomic(&blocked, b"new", None, Symlink::Replace).is_err());
        assert_eq!(entries(dir.path()), ["blocked", "f.toml", "outside"]);
    }

    fn env(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn empty_or_relative_dir_variables_are_ignored() {
        // The XDG spec: an empty or relative value is as if unset.
        let p = Paths::from_env(&env(&[
            ("HOME", "/h"),
            ("XDG_CONFIG_HOME", ""),
            ("XDG_CACHE_HOME", "relative/cache"),
            ("SMOLBENTO_DATA_DIR", ""),
            ("XDG_DATA_HOME", "/xd"),
        ]))
        .unwrap();
        assert_eq!(p.config, PathBuf::from("/h/.config/smolbento"));
        assert_eq!(p.cache, PathBuf::from("/h/.cache/smolbento"));
        assert_eq!(p.data, PathBuf::from("/xd/smolbento"));
    }

    #[test]
    fn a_relative_own_dir_is_taken_from_the_current_directory() {
        // Else `./d` and its absolute spelling are two unit namespaces.
        let p = Paths::from_env(&env(&[("HOME", "/h"), ("SMOLBENTO_DATA_DIR", "./d")])).unwrap();
        assert_eq!(p.data, std::env::current_dir().unwrap().join("d"));
    }

    #[test]
    fn paths_precedence() {
        let p = Paths::from_env(&env(&[("HOME", "/h")])).unwrap();
        assert_eq!(p.config, PathBuf::from("/h/.config/smolbento"));
        assert_eq!(p.cache, PathBuf::from("/h/.cache/smolbento"));
        assert_eq!(p.data, PathBuf::from("/h/.local/share/smolbento"));
        let p = Paths::from_env(&env(&[
            ("HOME", "/h"),
            ("XDG_CONFIG_HOME", "/x"),
            ("XDG_DATA_HOME", "/xd"),
        ]))
        .unwrap();
        assert_eq!(p.config, PathBuf::from("/x/smolbento"));
        assert_eq!(p.data, PathBuf::from("/xd/smolbento"));
        let p = Paths::from_env(&env(&[
            ("SMOLBENTO_CONFIG_DIR", "/c"),
            ("SMOLBENTO_CACHE_DIR", "/k"),
            ("SMOLBENTO_DATA_DIR", "/d"),
            ("XDG_DATA_HOME", "/xd"),
        ]))
        .unwrap();
        assert_eq!(
            (p.config.clone(), p.cache.clone(), p.data.clone()),
            (
                PathBuf::from("/c"),
                PathBuf::from("/k"),
                PathBuf::from("/d")
            )
        );
        assert_eq!(p.sessions(), PathBuf::from("/k/sessions"));
        assert_eq!(p.kit_cache(), PathBuf::from("/k/kits"));
        assert_eq!(p.kit_host_mounts(), PathBuf::from("/d/kit-host-mounts"));
    }

    #[test]
    fn settings_default_file_env() {
        let dir = tempfile::tempdir().unwrap();
        let e = env(&[
            ("SMOLBENTO_CONFIG_DIR", dir.path().to_str().unwrap()),
            ("SMOLBENTO_CACHE_DIR", "/k"),
            ("SMOLBENTO_DATA_DIR", "/d"),
        ]);
        let paths = Paths::from_env(&e).unwrap();

        let mut s = Settings::load(&paths, e.clone()).0;
        assert_eq!(
            s.get("docker.enabled").unwrap(),
            ("true".to_string(), Source::Default)
        );
        s.set("docker.enabled", "false").unwrap();

        let s = Settings::load(&paths, e.clone()).0;
        assert_eq!(
            s.get("docker.enabled").unwrap(),
            ("false".to_string(), Source::File)
        );
        assert!(!s.bool("docker.enabled").unwrap());

        let mut with_env = e.clone();
        with_env.insert("SMOLBENTO_DOCKER".into(), "1".into());
        let mut s = Settings::load(&paths, with_env).0;
        assert_eq!(
            s.get("docker.enabled").unwrap(),
            ("1".to_string(), Source::Env)
        );
        assert!(s.bool("docker.enabled").unwrap());

        s.unset("docker.enabled").unwrap();
        let s = Settings::load(&paths, e).0;
        assert_eq!(s.get("docker.enabled").unwrap().1, Source::Default);
    }

    #[test]
    fn rejects_unknown_keys_and_bad_bools() {
        let dir = tempfile::tempdir().unwrap();
        let e = env(&[
            ("SMOLBENTO_CONFIG_DIR", dir.path().to_str().unwrap()),
            ("SMOLBENTO_CACHE_DIR", "/k"),
            ("SMOLBENTO_DATA_DIR", "/d"),
        ]);
        let mut s = Settings::load(&Paths::from_env(&e).unwrap(), e).0;
        assert!(
            s.get("nope")
                .unwrap_err()
                .to_string()
                .contains("unknown setting")
        );
        assert!(s.set("docker.enabled", "maybe").is_err());
        s.set("smolvm.path", "/opt/smolvm").unwrap();
        assert_eq!(s.value("smolvm.path").unwrap(), "/opt/smolvm");
    }

    #[test]
    fn image_cache_size_defaults_to_40g_and_must_be_a_size() {
        let dir = tempfile::tempdir().unwrap();
        let e = env(&[
            ("SMOLBENTO_CONFIG_DIR", dir.path().to_str().unwrap()),
            ("SMOLBENTO_CACHE_DIR", "/k"),
            ("SMOLBENTO_DATA_DIR", "/d"),
        ]);
        let paths = Paths::from_env(&e).unwrap();
        let mut s = Settings::load(&paths, e.clone()).0;
        assert_eq!(s.image_cache_bytes().unwrap(), 40 << 30);
        assert!(s.set("smolvm.image-cache-size", "lots").is_err());
        assert!(s.set("smolvm.image-cache-size", "0").is_err());
        s.set("smolvm.image-cache-size", "60G").unwrap();
        assert_eq!(s.image_cache_bytes().unwrap(), 60 << 30);
        let mut bad = e;
        bad.insert("SMOLBENTO_IMAGE_CACHE_SIZE".into(), "big".into());
        let s = Settings::load(&paths, bad).0;
        let err = format!("{:#}", s.image_cache_bytes().unwrap_err());
        assert!(err.contains("smolvm.image-cache-size"), "{err}");
    }

    #[test]
    fn skills_default_mode_is_readonly_and_must_be_a_mode() {
        let dir = tempfile::tempdir().unwrap();
        let e = env(&[
            ("SMOLBENTO_CONFIG_DIR", dir.path().to_str().unwrap()),
            ("SMOLBENTO_CACHE_DIR", "/k"),
            ("SMOLBENTO_DATA_DIR", "/d"),
        ]);
        let paths = Paths::from_env(&e).unwrap();
        let mut s = Settings::load(&paths, e.clone()).0;
        assert_eq!(s.value("skills.defaultMode").unwrap(), "readonly");
        assert!(s.set("skills.defaultMode", "rw").is_err());
        s.set("skills.defaultMode", "off").unwrap();
        assert_eq!(
            crate::skills::resolve_mode(None, &s).unwrap(),
            crate::skills::Mode::Off
        );
        let mut bad = e;
        bad.insert("SMOLBENTO_SKILLS_DEFAULT_MODE".into(), "on".into());
        let s = Settings::load(&paths, bad).0;
        let err = crate::skills::resolve_mode(None, &s)
            .unwrap_err()
            .to_string();
        assert!(err.contains("setting skills.defaultMode"), "{err}");
    }

    #[test]
    fn invalid_file_falls_back_to_env_and_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let e = env(&[
            ("SMOLBENTO_CONFIG_DIR", dir.path().to_str().unwrap()),
            ("SMOLBENTO_CACHE_DIR", "/k"),
            ("SMOLBENTO_DATA_DIR", "/d"),
            ("SMOLBENTO_SMOLVM", "/opt/smolvm"),
        ]);
        let paths = Paths::from_env(&e).unwrap();
        fs::write(paths.config_file(), "not = [valid").unwrap();
        let (s, err) = Settings::load(&paths, e);
        assert!(err.unwrap().contains("TOML parse error"));
        assert_eq!(s.get("docker.enabled").unwrap().1, Source::Default);
        assert_eq!(s.get("smolvm.path").unwrap().1, Source::Env);
    }

    #[test]
    fn misplaced_and_misspelled_settings_are_reported() {
        let dir = tempfile::tempdir().unwrap();
        let e = env(&[
            ("SMOLBENTO_CONFIG_DIR", dir.path().to_str().unwrap()),
            ("SMOLBENTO_CACHE_DIR", "/k"),
            ("SMOLBENTO_DATA_DIR", "/d"),
        ]);
        let paths = Paths::from_env(&e).unwrap();
        let load = |text: &str| {
            fs::write(paths.config_file(), text).unwrap();
            Settings::load(&paths, e.clone())
        };
        let good = "[settings]\n\"docker.enabled\" = \"false\"\n";
        for bad in [
            "[kit]\nrequireSignature = true\n",
            "kit.requireSignature = true\n",
        ] {
            let err = load(bad).1.unwrap();
            assert!(err.contains("unknown section or name 'kit'"), "{err}");
        }
        // The settings that are right survive a `settings set`, which drops the rest.
        let (mut s, err) = load(&format!("{good}[kit]\nx = 1\n"));
        assert!(err.is_some());
        s.set("kit.requireSignature", "true").unwrap();
        let (s, err) = Settings::load(&paths, e.clone());
        assert_eq!((err, s.bool("docker.enabled").unwrap()), (None, false));
        // Another version's setting mustn't stop every command.
        let (s, err) = load(&format!("{good}\"kit.requireSignatures\" = \"true\"\n"));
        assert_eq!((err, s.unknown()), (None, vec!["kit.requireSignatures"]));
    }

    #[test]
    fn a_disk_size_is_checked_when_set() {
        let dir = tempfile::tempdir().unwrap();
        let e = env(&[
            ("SMOLBENTO_CONFIG_DIR", dir.path().to_str().unwrap()),
            ("SMOLBENTO_CACHE_DIR", "/k"),
            ("SMOLBENTO_DATA_DIR", "/d"),
        ]);
        let mut s = Settings::load(&Paths::from_env(&e).unwrap(), e).0;
        assert!(s.set("sandbox.disk.dockerVolume", "lots").is_err());
        s.set("sandbox.disk.dockerVolume", "30g").unwrap();
        s.set("sandbox.disk.dockerVolume", "").unwrap();
    }

    /// Two `settings set` runs at once, each with the settings it loaded: neither change is lost.
    #[test]
    fn concurrent_sets_keep_both_settings() {
        let (_d, paths) = test_paths();
        let (mut a, _) = Settings::load(&paths, BTreeMap::new());
        let (mut b, _) = Settings::load(&paths, BTreeMap::new());
        a.set("docker.enabled", "false").unwrap();
        b.set("env.rememberHostCommands", "true").unwrap();
        let (s, _) = Settings::load(&paths, BTreeMap::new());
        assert_eq!(s.get("docker.enabled").unwrap().1, Source::File);
        assert_eq!(s.get("env.rememberHostCommands").unwrap().1, Source::File);
        // The one that set last sees both, as the next command would.
        assert_eq!(b.get("docker.enabled").unwrap().1, Source::File);
    }

    #[test]
    fn remember_host_commands_defaults_to_false() {
        let (_d, paths) = test_paths();
        let (mut s, _) = Settings::load(&paths, BTreeMap::new());
        assert!(!s.bool("env.rememberHostCommands").unwrap());
        assert!(s.set("env.rememberHostCommands", "maybe").is_err());
        s.set("env.rememberHostCommands", "true").unwrap();
        assert!(s.bool("env.rememberHostCommands").unwrap());
    }
}
