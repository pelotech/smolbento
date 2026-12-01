//! Registry logins a hosted sandbox's egress process adds to its requests (`secret set
//! --registry` with `--all-sandboxes` or `--sandbox`): `Authorization`, only where the guest sent
//! none. A client asks the token server anonymously and gets a token for the login; the Bearer
//! token it then sends is left alone.

use crate::kits::registry::auth::{api_host, basic_value, token_server};
use crate::secrets::store::SecretStore;
use crate::secrets::{RegistryEntry, SecretsFile};
use egress_front::CredentialPolicy;

/// What `bindings` adds to the interceptor.
#[derive(Default)]
pub struct Registries {
    /// One binding per login, named `registry-<i>`.
    pub policy: CredentialPolicy,
    /// Each binding's value, by name.
    pub values: Vec<(String, String)>,
    /// Every bound host: decrypted, but not allowed by a login (the sandbox's policy decides).
    pub hosts: Vec<String>,
    /// The logins left out, as log lines: hosts only, never values.
    pub skipped: Vec<String>,
}

/// ENTRY's bindings, NAME and NAME-token: the registry on every path, and a token server on
/// another host only at its token path, as that host may serve much else (gitlab.com for
/// registry.gitlab.com). Fails for a login smolvm can't bind: a registry with a port or an IP.
pub fn login_policy(name: &str, entry: &RegistryEntry) -> Result<CredentialPolicy, String> {
    let mut scoped = vec![(name.to_string(), api_host(&entry.host).to_string(), None)];
    if let Some((server, path)) = token_server(entry) {
        scoped.push((format!("{name}-token"), server, Some(path)));
    }
    let credentials: Vec<_> = scoped
        .iter()
        .map(|(name, host, path)| {
            serde_json::json!({
                "name": name,
                "environment_variable": "",
                "allowed_hosts": [host],
                "set_header": "authorization",
                "set_header_if_absent": true,
                "paths": path.iter().collect::<Vec<_>>(),
            })
        })
        .collect();
    let policy: CredentialPolicy =
        serde_json::from_value(serde_json::json!({ "credentials": credentials }))
            .expect("binding fields are valid");
    policy.validate(None).map_err(|e| e.to_string())?;
    Ok(policy)
}

/// The registry logins `sandbox` gets (`SecretsFile::sandbox_logins`), read from STORE now. A
/// login that can't be bound or read is left out, so its requests go out as the guest sent them.
pub fn bindings(secrets: &SecretsFile, sandbox: &str, store: &dyn SecretStore) -> Registries {
    let mut out = Registries::default();
    for (i, entry) in secrets.sandbox_logins(sandbox).iter().enumerate() {
        let host = &entry.host;
        let policy = match login_policy(&format!("registry-{i}"), entry) {
            Ok(p) => p,
            Err(e) => {
                out.skipped.push(format!(
                    "registry login {host} can't be added to requests: {e}"
                ));
                continue;
            }
        };
        let password = match store.get(&entry.account()) {
            Ok(Some(p)) => p,
            Ok(None) => {
                out.skipped.push(format!(
                    "registry login {host} has no stored value; not used"
                ));
                continue;
            }
            Err(e) => {
                out.skipped
                    .push(format!("registry login {host}: {e:#}; not used"));
                continue;
            }
        };
        let value = basic_value(entry, &password);
        for b in &policy.credentials {
            out.values.push((b.name.clone(), value.clone()));
            out.hosts.extend(b.allowed_hosts.iter().cloned());
        }
        out.policy.credentials.extend(policy.credentials);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secrets::store::{MemoryStore, SecretStore};

    fn login(host: &str) -> RegistryEntry {
        RegistryEntry {
            host: host.into(),
            username: None,
            auth_endpoint: None,
            sandbox: None,
            all_sandboxes: true,
        }
    }

    fn file(hosts: &[&str]) -> SecretsFile {
        SecretsFile {
            registries: hosts.iter().map(|h| login(h)).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn binds_each_login_with_if_absent() {
        let store = MemoryStore::default();
        store.set(&login("ghcr.io").account(), "pw").unwrap();
        let r = bindings(&file(&["ghcr.io"]), "web", &store);
        assert!(r.skipped.is_empty(), "{:?}", r.skipped);
        let b = &serde_json::to_value(&r.policy.credentials).unwrap()[0];
        assert_eq!(b["name"], "registry-0");
        assert_eq!(b["environment_variable"], "");
        assert_eq!(b["allowed_hosts"], serde_json::json!(["ghcr.io"]));
        assert_eq!(b["set_header"], "authorization");
        assert_eq!(b["set_header_if_absent"], true);
        assert_eq!(b.get("paths"), None, "the registry: every path");
        assert_eq!(
            r.values,
            [("registry-0".to_string(), "Basic dG9rZW46cHc=".to_string())]
        );
        assert_eq!(r.hosts, ["ghcr.io"]);
    }

    #[test]
    fn a_token_server_on_another_host_gets_only_its_path() {
        let store = MemoryStore::default();
        let mut gitlab = login("registry.gitlab.com");
        gitlab.auth_endpoint = Some("https://gitlab.com/jwt/auth".into());
        store.set(&gitlab.account(), "pw").unwrap();
        let secrets = SecretsFile {
            registries: vec![gitlab],
            ..Default::default()
        };
        let r = bindings(&secrets, "web", &store);
        let b = serde_json::to_value(&r.policy.credentials).unwrap();
        assert_eq!(b[0]["name"], "registry-0");
        assert_eq!(
            b[0]["allowed_hosts"],
            serde_json::json!(["registry.gitlab.com"])
        );
        assert_eq!(b[0].get("paths"), None, "the registry: every path");
        assert_eq!(b[1]["name"], "registry-0-token");
        assert_eq!(b[1]["allowed_hosts"], serde_json::json!(["gitlab.com"]));
        assert_eq!(b[1]["paths"], serde_json::json!(["/jwt/auth"]));
        assert_eq!(b[1]["set_header_if_absent"], true);
        assert_eq!(r.values.len(), 2);
        assert_eq!(r.values[0].1, r.values[1].1);
        assert_eq!(r.hosts, ["registry.gitlab.com", "gitlab.com"]);
    }

    #[test]
    fn login_policy_refuses_a_port_or_an_ip() {
        assert!(login_policy("r", &login("ghcr.io")).is_ok());
        for host in ["reg.corp:5000", "10.0.0.5"] {
            let e = login_policy("r", &login(host)).unwrap_err();
            assert!(e.contains(host), "{e}");
        }
    }

    #[test]
    fn skips_a_login_with_no_value_or_a_port() {
        let store = MemoryStore::default();
        store.set(&login("reg.corp:5000").account(), "pw").unwrap();
        store.set(&login("docker.io").account(), "pw").unwrap();
        let r = bindings(
            &file(&["ghcr.io", "reg.corp:5000", "docker.io"]),
            "web",
            &store,
        );
        assert_eq!(r.skipped.len(), 2, "{:?}", r.skipped);
        assert!(r.skipped[0].contains("ghcr.io"), "{:?}", r.skipped);
        assert!(r.skipped[1].contains("reg.corp:5000"), "{:?}", r.skipped);
        let b = serde_json::to_value(&r.policy.credentials).unwrap();
        assert_eq!(
            b[0]["allowed_hosts"],
            serde_json::json!(["registry-1.docker.io"])
        );
        assert_eq!(b[1]["allowed_hosts"], serde_json::json!(["auth.docker.io"]));
        assert_eq!(b[1]["paths"], serde_json::json!(["/token"]));
        assert_eq!(r.hosts, ["registry-1.docker.io", "auth.docker.io"]);
        assert_eq!(r.values.len(), 2);
    }
}
