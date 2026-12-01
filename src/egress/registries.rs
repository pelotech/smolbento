//! Registry logins a hosted sandbox's egress process adds to its requests (`secret set
//! --registry` with `--all-sandboxes` or `--sandbox`): `Authorization`, only where the guest sent
//! none. A client asks the token server anonymously and gets a token for the login; the Bearer
//! token it then sends is left alone.

use crate::kits::registry::auth::{basic_value, login_hosts};
use crate::secrets::SecretsFile;
use crate::secrets::store::SecretStore;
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

/// The registry logins `sandbox` gets (`SecretsFile::sandbox_logins`), read from STORE now. A
/// login that can't be read or bound is left out, so its requests go out as the guest sent them.
pub fn bindings(secrets: &SecretsFile, sandbox: &str, store: &dyn SecretStore) -> Registries {
    let mut out = Registries::default();
    for (i, entry) in secrets.sandbox_logins(sandbox).iter().enumerate() {
        let host = &entry.host;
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
        let name = format!("registry-{i}");
        let hosts = login_hosts(entry);
        let binding: CredentialPolicy = serde_json::from_value(serde_json::json!({
            "credentials": [{
                "name": name,
                "environment_variable": "",
                "allowed_hosts": hosts,
                "set_header": "authorization",
                "set_header_if_absent": true,
            }]
        }))
        .expect("binding fields are valid");
        // smolvm binds DNS names only: a registry with a port or an IP can't be.
        if let Err(e) = binding.validate(None) {
            out.skipped.push(format!(
                "registry login {host} can't be added to requests: {e}"
            ));
            continue;
        }
        out.policy.credentials.extend(binding.credentials);
        out.values.push((name, basic_value(entry, &password)));
        out.hosts.extend(hosts);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secrets::RegistryEntry;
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
        assert_eq!(r.values.len(), 1);
    }
}
