use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// A machine's lifecycle state as smolvm reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum MachineState {
    Created,
    Running,
    Stopped,
    #[serde(other)]
    Other,
}

/// One machine from `smolvm machine ls --json` or `machine status --json`. Unknown fields are ignored.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct Machine {
    pub name: String,
    pub state: MachineState,
    #[serde(default)]
    pub image: Option<String>,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    /// Only `machine status --json` reports these.
    #[serde(default)]
    pub published_ports: Vec<PublishedPort>,
    /// Credential bindings (never values); none listed counts as none held.
    #[serde(default)]
    pub credentials: Vec<serde_json::Value>,
    /// The allow list: neither of them when the machine may reach any destination.
    #[serde(default)]
    pub allowed_hosts: Option<Vec<String>>,
    #[serde(default)]
    pub allowed_cidrs: Option<Vec<String>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
pub struct PublishedPort {
    pub host: u16,
    pub guest: u16,
}

/// One line of `smolvm machine egress-events --json`: a request the policy refused.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct EgressEvent {
    pub timestamp: String,
    pub operation: String,
    pub dest: String,
    /// Not smolvm's: it blocks only what no rule allows. Ours are `egress::log`'s.
    #[serde(skip, default = "no_allow_rule")]
    pub reason: String,
}

fn no_allow_rule() -> String {
    "no allow rule".into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ls_json() {
        let machines: Vec<Machine> =
            serde_json::from_str(include_str!("../../tests/fixtures/smolvm/ls.json")).unwrap();
        assert_eq!(machines.len(), 2);
        assert_eq!(machines[0].name, "sbx-claude-myrepo");
        assert_eq!(machines[0].state, MachineState::Running);
        assert_eq!(machines[0].labels["sbx.name"], "claude-myrepo");
        assert_eq!(machines[1].state, MachineState::Stopped);
        assert!(machines[1].labels.is_empty());
    }

    #[test]
    fn parses_status_json_with_ports() {
        let m: Machine =
            serde_json::from_str(include_str!("../../tests/fixtures/smolvm/status.json")).unwrap();
        assert_eq!(
            m.published_ports,
            vec![PublishedPort {
                host: 18080,
                guest: 80
            }]
        );
    }

    #[test]
    fn parses_egress_events() {
        let events: Vec<EgressEvent> = serde_json::from_str(
            r#"[{"timestamp":"2026-10-26T14:37:58Z","operation":"resolve","dest":"example.com"}]"#,
        )
        .unwrap();
        assert_eq!(events[0].dest, "example.com");
        assert_eq!(events[0].operation, "resolve");
    }

    #[test]
    fn unknown_state_is_other() {
        let m: Machine = serde_json::from_str(r#"{"name":"x","state":"paused"}"#).unwrap();
        assert_eq!(m.state, MachineState::Other);
    }
}
