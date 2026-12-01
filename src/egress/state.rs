//! A hosted sandbox's on-disk egress state: its CA and front token.

use super::{Binding, Label};
use crate::config::{Paths, Symlink, write_atomic};
use crate::sandbox::{name, options::free_port};
use crate::smolvm::Credential;
use crate::util::create_private_dir;
use anyhow::{Context, Result, bail};
use egress_front::{CredentialPolicy, MachineCa, broad_ca, generate_placeholders};
use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prepared {
    pub label: Label,
    /// The CA's guest-facing half, mounted at `/run/smol/credentials`.
    pub ca_guest_dir: PathBuf,
}

/// Adds a binding with a fresh placeholder for each of `creds` that `label` doesn't have yet;
/// existing bindings and their placeholders are left as they are.
pub fn add_bindings(label: &mut Label, creds: &[Credential]) {
    for c in creds {
        let name = Credential::binding(&c.env_var);
        if !label.bindings.iter().any(|b| b.name == name) {
            label.bindings.push(Binding {
                name,
                env: c.env_var.clone(),
                hosts: c.hosts.clone(),
                set_header: c.set_header.clone(),
                headers: c.headers.clone(),
                placeholder: String::new(),
            });
        }
    }
    let placeholders = generate_placeholders(&policy(label));
    for b in label
        .bindings
        .iter_mut()
        .filter(|b| b.placeholder.is_empty())
    {
        b.placeholder = placeholders[&b.name].clone();
    }
}

pub fn prepare(paths: &Paths, sandbox: &str, creds: &[Credential]) -> Result<Prepared> {
    let dir = paths.egress(sandbox);
    // A leftover from an earlier create must not leak a stale CA or token.
    forget(paths, sandbox)?;
    create_private_dir(&dir)?;

    // Unconstrained: the hosts it decrypts (ruled ones, chosen live) aren't known at create.
    broad_ca(&name::machine_name(sandbox))?.save(&dir.join("ca"))?;

    let tok: [u8; 32] = rand::random();
    let tok = crate::util::hex(&tok);
    write_atomic(
        &dir.join("token"),
        tok.as_bytes(),
        Some(0o600),
        Symlink::Replace,
    )?;

    let mut label = Label {
        port: free_port()?,
        bindings: vec![],
    };
    add_bindings(&mut label, creds);
    Ok(Prepared {
        label,
        ca_guest_dir: MachineCa::guest_dir(&dir.join("ca")),
    })
}

/// A fork's egress state: a copy of its parent's CA and token, which the copied guest memory already
/// trusts and holds, and the parent's label (its placeholders) on a port of its own. Nothing is left
/// under the fork's name on failure.
pub fn copy_for_fork(
    paths: &Paths,
    parent: &str,
    fork: &str,
    parent_label: &Label,
) -> Result<Label> {
    let (from, to) = (paths.egress(parent), paths.egress(fork));
    if !MachineCa::exists(&from.join("ca")) {
        bail!("{parent} has no CA in {}; recreate it", from.display());
    }
    forget(paths, fork)?;
    let copied = (|| {
        create_private_dir(&to)?;
        // The CA and token only: the parent's egress.log stays its own.
        std::fs::create_dir(to.join("ca"))?;
        crate::skills::store::copy_tree(&from.join("ca"), &to.join("ca"))?;
        // `fs::copy` keeps the 0600 mode.
        std::fs::copy(from.join("token"), to.join("token")).context("copying the token")?;
        Ok(Label {
            port: free_port()?,
            ..parent_label.clone()
        })
    })();
    if copied.is_err() {
        let _ = forget(paths, fork);
    }
    copied
}

pub fn token(paths: &Paths, sandbox: &str) -> Result<String> {
    let path = paths.egress(sandbox).join("token");
    Ok(std::fs::read_to_string(&path)
        .with_context(|| format!("reading {}", path.display()))?
        .trim()
        .to_string())
}

pub fn load_ca(paths: &Paths, sandbox: &str) -> Result<MachineCa> {
    MachineCa::load(
        &paths.egress(sandbox).join("ca"),
        &name::machine_name(sandbox),
    )
}

pub fn forget(paths: &Paths, sandbox: &str) -> Result<()> {
    match std::fs::remove_dir_all(paths.egress(sandbox)) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}

/// One binding per label entry, with the default methods.
pub fn policy(label: &Label) -> CredentialPolicy {
    let credentials = label
        .bindings
        .iter()
        .map(|b| {
            serde_json::from_value(serde_json::json!({
                "name": b.name,
                "environment_variable": b.env,
                "allowed_hosts": b.hosts,
                "set_header": b.set_header,
                "headers": b.headers,
            }))
            .expect("binding fields are valid")
        })
        .collect();
    CredentialPolicy { credentials }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::os::unix::fs::PermissionsExt;

    fn paths(dir: &std::path::Path) -> Paths {
        let e: BTreeMap<String, String> = [
            ("SMOLBENTO_CONFIG_DIR", "/c"),
            ("SMOLBENTO_CACHE_DIR", "/k"),
            ("SMOLBENTO_DATA_DIR", dir.to_str().unwrap()),
        ]
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .into();
        Paths::from_env(&e).unwrap()
    }

    fn cred(env: &str, host: &str, header: Option<&str>) -> Credential {
        Credential {
            env_var: env.into(),
            hosts: vec![host.into()],
            headers: Vec::new(),
            set_header: header.map(String::from),
        }
    }

    fn mode(p: &std::path::Path) -> u32 {
        std::fs::metadata(p).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn prepare_writes_a_private_ca_and_token() {
        let d = tempfile::tempdir().unwrap();
        let p = paths(d.path());
        let got = prepare(&p, "w", &[cred("GH_TOKEN", "*.github.com", None)]).unwrap();
        let dir = p.egress("w");
        assert_eq!(mode(&dir), 0o700);
        assert_eq!(mode(&dir.join("token")), 0o600);
        let t = token(&p, "w").unwrap();
        assert_eq!(t.len(), 64);
        assert!(t.bytes().all(|b| b.is_ascii_hexdigit()));
        assert!(load_ca(&p, "w").unwrap().permitted().is_empty(), "broad");
        assert_eq!(mode(&dir.join("ca").join("ca.key")), 0o600);
        assert!(got.ca_guest_dir.starts_with(&dir));
        assert!(got.label.port > 0);
    }

    #[test]
    fn prepare_without_credentials_mounts_the_ca() {
        let d = tempfile::tempdir().unwrap();
        let p = paths(d.path());
        let got = prepare(&p, "w", &[]).unwrap();
        assert!(got.label.bindings.is_empty());
        // Ruled hosts are decrypted without a binding, so the guest trusts the CA from the start.
        assert_eq!(
            got.ca_guest_dir,
            MachineCa::guest_dir(&p.egress("w").join("ca"))
        );
    }

    #[test]
    fn a_credentials_headers_reach_the_interceptor() {
        let mut label = Label {
            port: 1,
            bindings: vec![],
        };
        let mut c = cred("ONE_KEY", "api.one.com", None);
        c.headers = vec!["x-api-key".into()];
        add_bindings(&mut label, &[c]);
        assert_eq!(label.bindings[0].headers, ["x-api-key"]);
        let back = Label::from_label(&label.to_label()).unwrap();
        assert_eq!(back, label);
        assert_eq!(policy(&label).credentials[0].headers, ["x-api-key"]);
    }

    #[test]
    fn prepare_labels_each_credential_with_a_placeholder() {
        let d = tempfile::tempdir().unwrap();
        let p = paths(d.path());
        let creds = [
            cred("GH_TOKEN", "api.github.com", None),
            cred("NPM_TOKEN", "registry.npmjs.org", Some("Authorization")),
        ];
        let b = prepare(&p, "w", &creds).unwrap().label.bindings;
        assert_eq!(b[0].name, "gh_token");
        assert_eq!(b[0].env, "GH_TOKEN");
        assert_eq!(b[0].hosts, ["api.github.com"]);
        assert_eq!(b[1].set_header.as_deref(), Some("Authorization"));
        assert!(!b[0].placeholder.is_empty() && b[0].placeholder != b[1].placeholder);
        assert_eq!(
            policy(&Label {
                port: 1,
                bindings: b
            })
            .credentials
            .len(),
            2
        );
    }

    #[test]
    fn copy_for_fork_keeps_the_ca_and_token_and_takes_a_new_port() {
        let d = tempfile::tempdir().unwrap();
        let p = paths(d.path());
        let parent = prepare(&p, "a", &[cred("GH_TOKEN", "api.github.com", None)])
            .unwrap()
            .label;
        // A stale fork directory is replaced, not merged.
        std::fs::create_dir_all(p.egress("b")).unwrap();
        std::fs::write(p.egress("b").join("stale"), "x").unwrap();
        let got = copy_for_fork(&p, "a", "b", &parent).unwrap();
        assert_eq!(got.bindings, parent.bindings);
        assert!(got.port > 0);
        assert_eq!(token(&p, "b").unwrap(), token(&p, "a").unwrap());
        let (a, b) = (load_ca(&p, "a").unwrap(), load_ca(&p, "b").unwrap());
        assert_eq!(a.certificate_pem(), b.certificate_pem());
        let dir = p.egress("b");
        assert!(!dir.join("stale").exists());
        assert_eq!(mode(&dir), 0o700);
        assert_eq!(mode(&dir.join("token")), 0o600);
        assert_eq!(mode(&dir.join("ca").join("ca.key")), 0o600);
        assert!(p.egress("a").join("token").exists(), "the parent's stays");
    }

    #[test]
    fn copy_for_fork_without_the_parent_dir_fails_and_leaves_nothing() {
        let d = tempfile::tempdir().unwrap();
        let p = paths(d.path());
        let label = Label {
            port: 1,
            bindings: vec![],
        };
        assert!(copy_for_fork(&p, "a", "b", &label).is_err());
        assert!(!p.egress("b").exists());
    }

    #[test]
    fn forget_removes_the_state_and_tolerates_none() {
        let d = tempfile::tempdir().unwrap();
        let p = paths(d.path());
        forget(&p, "w").unwrap();
        prepare(&p, "w", &[cred("A", "a.com", None)]).unwrap();
        forget(&p, "w").unwrap();
        assert!(!p.egress("w").exists());
    }
}
