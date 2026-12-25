//! sbx-compatible network policy: the mode and rules in `policy.toml`.

pub mod compile;
pub mod log;
pub mod notes;
pub mod presets;
pub mod rules;

use std::collections::BTreeMap;

use anyhow::Result;
use serde::{Deserialize, Serialize};

use crate::config::Paths;
use crate::kits::model::Rules;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    AllowAll,
    Balanced,
    DenyAll,
}

impl Mode {
    pub fn name(self) -> &'static str {
        match self {
            Mode::AllowAll => "allow-all",
            Mode::Balanced => "balanced",
            Mode::DenyAll => "deny-all",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Decision {
    Allow,
    Deny,
}

impl Decision {
    pub fn name(self) -> &'static str {
        match self {
            Decision::Allow => "allow",
            Decision::Deny => "deny",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
// A misspelled name would drop a deny, or widen a rule.
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: String,
    pub decision: Decision,
    pub resources: Vec<String>,
    #[serde(default = "default_created_via")]
    pub created_via: String,
    /// sbx HTTP qualifiers, enforced per request for hosted sandboxes (`egress::request_rules`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// `--query`, as `normalise_query` gives it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query: Option<String>,
}

/// `created_via` of the allow rule for a `--static-mcp` server's host.
pub const MCP_VIA: &str = "mcp";
/// `created_via` of a kit's runtime rules: `kit:<kit>`.
pub const KIT_VIA: &str = "kit:";
/// `created_via` of a kit's install-phase rules: `kit-install:<kit>`. Like any rule they apply
/// while they're in the policy: the steps that run the install hooks remove them afterwards, and a
/// start removes any an interrupted create or `kit add` left (`provision::start_plan`).
pub const KIT_INSTALL_VIA: &str = "kit-install:";
/// `created_via` of a kit's runtime rules while install hooks run: `kit-pending:<kit>`. They don't
/// apply (`Policy::rules_for` leaves them out) until `Policy::end_install`.
pub const KIT_PENDING_VIA: &str = "kit-pending:";

/// When a kit's rules apply (network-policy@1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Applies {
    /// While the install hooks run, and not after.
    Install,
    /// From when the install hooks are done.
    Pending,
    /// Now, and for the sandbox's life.
    Runtime,
}

impl Applies {
    fn via(self) -> &'static str {
        match self {
            Applies::Install => KIT_INSTALL_VIA,
            Applies::Pending => KIT_PENDING_VIA,
            Applies::Runtime => KIT_VIA,
        }
    }
}

impl Rule {
    /// The rule's resources, parsed (they were validated when the rule was added).
    pub fn parsed(&self) -> impl Iterator<Item = rules::Resource> + '_ {
        self.resources
            .iter()
            .filter_map(|x| rules::Resource::parse(x).ok())
    }

    /// Where the rule came from: "kit" when a kit added it (runtime or install phase), "mcp" for
    /// a `--static-mcp` server's host, else "local".
    pub fn source(&self) -> &'static str {
        if self.runtime_kit().is_some() || self.is_kit_install() {
            "kit"
        } else if self.created_via == MCP_VIA {
            "mcp"
        } else {
            "local"
        }
    }

    /// A kit's rule, runtime or install phase (`source` "kit").
    pub fn is_kit(&self) -> bool {
        self.source() == "kit"
    }

    /// The kit whose runtime rule this is, pending or not.
    pub fn runtime_kit(&self) -> Option<&str> {
        (self.created_via.strip_prefix(KIT_VIA))
            .or_else(|| self.created_via.strip_prefix(KIT_PENDING_VIA))
    }

    /// A kit's runtime rule that waits for the install hooks to end.
    pub fn is_pending(&self) -> bool {
        self.created_via.starts_with(KIT_PENDING_VIA)
    }

    /// Makes a pending rule apply; any other stays as it is.
    fn activate(&mut self) {
        if let Some(kit) = self.created_via.strip_prefix(KIT_PENDING_VIA) {
            self.created_via = format!("{KIT_VIA}{kit}");
        }
    }

    /// An install-phase kit rule.
    pub fn is_kit_install(&self) -> bool {
        self.created_via.starts_with(KIT_INSTALL_VIA)
    }

    /// A rule with `--method`, `--path` or `--query`: it acts on requests, not on the whole host.
    pub fn is_request(&self) -> bool {
        self.method.is_some() || self.path.is_some() || self.query.is_some()
    }
}

fn default_created_via() -> String {
    "added".into()
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxPolicy {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<Rule>,
    /// v0.24 and older wrote it; ignored since.
    #[serde(default, skip_serializing)]
    pub deny_network: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    /// `None` until the user chooses (the first `run`/`create` asks).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<Mode>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<Rule>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub sandboxes: BTreeMap<String, SandboxPolicy>,
    /// Approvals answered `dismiss`: sandbox, then host, then the newest blocked request at the
    /// time. A later block of the host asks again.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub dismissed: BTreeMap<String, BTreeMap<String, String>>,
}

/// `--method` as one canonical list: uppercase, comma-separated, sorted and deduped. `None` when
/// it names no method.
pub fn normalise_methods(m: &str) -> Option<String> {
    let mut v: Vec<String> = m
        .split(',')
        .map(|x| x.trim().to_ascii_uppercase())
        .filter(|x| !x.is_empty())
        .collect();
    v.sort();
    v.dedup();
    (!v.is_empty()).then(|| v.join(","))
}

/// `--query` as one canonical list: comma-separated, sorted and deduped. `None` when it names none.
pub fn normalise_query<S: AsRef<str>>(q: &[S]) -> Option<String> {
    let mut v: Vec<&str> = (q.iter().flat_map(|x| x.as_ref().split(',')))
        .map(str::trim)
        .filter(|x| !x.is_empty())
        .collect();
    v.sort_unstable();
    v.dedup();
    (!v.is_empty()).then(|| v.join(","))
}

/// What a rule id hashes as its scope: kit rules get their kit too, so they never share an id
/// with a user rule for the same resources. A kit's install and runtime rules share the scope: an
/// install rule that is also a runtime rule is the runtime rule, and outlives the install phase.
fn id_scope(sandbox: &str, created_via: &str) -> String {
    let kit = [KIT_VIA, KIT_INSTALL_VIA, KIT_PENDING_VIA]
        .iter()
        .find_map(|via| created_via.strip_prefix(via));
    match kit {
        Some(kit) => format!("{sandbox}|kit={kit}"),
        None => sandbox.to_string(),
    }
}

/// The id `policy ls` shows for a sandbox's aggregated kit rule (`kit:<sandbox>`): a stable hash
/// of the sandbox name, so it never changes as kits come and go.
pub fn kit_rule_id(sandbox: &str) -> String {
    rule_id(
        &format!("kit:{sandbox}"),
        Decision::Allow,
        &[],
        None,
        None,
        None,
    )
}

/// A short, stable id from the rule's content, qualifiers included (FNV-1a).
fn rule_id(
    scope: &str,
    decision: Decision,
    resources: &[String],
    method: Option<&str>,
    path: Option<&str>,
    query: Option<&str>,
) -> String {
    // Qualifiers are appended only when present, so ids of rules without them stay the same.
    let mut input = format!("{scope}|{}|{}", decision.name(), resources.join(","));
    if let Some(m) = method {
        input.push_str(&format!("|method={m}"));
    }
    if let Some(p) = path {
        input.push_str(&format!("|path={p}"));
    }
    if let Some(q) = query {
        input.push_str(&format!("|query={q}"));
    }
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in input.bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    format!("r-{:08x}", h as u32)
}

impl Policy {
    pub fn load(paths: &Paths) -> Result<Policy> {
        crate::config::load_toml(&paths.policy_file())
    }

    pub fn save(&self, paths: &Paths) -> Result<()> {
        crate::config::save_toml(&paths.policy_file(), self)
    }

    /// Saves the rules `ids` of `sandbox` from this copy into the policy file, under its lock,
    /// keeping what other commands changed since this copy was loaded; returns the policy saved.
    /// For a create or kit add, which hold their copy too long to hold the lock.
    pub fn save_rules(&self, paths: &Paths, sandbox: &str, ids: &[String]) -> Result<Policy> {
        Policy::update(paths, |fresh| {
            let rules = self
                .sandboxes
                .get(sandbox)
                .into_iter()
                .flat_map(|s| &s.rules);
            for rule in rules.filter(|r| ids.contains(&r.id)) {
                let entry = fresh.sandboxes.entry(sandbox.to_string()).or_default();
                match entry.rules.iter_mut().find(|r| r.id == rule.id) {
                    // One an interrupted `kit add` left may be of another phase.
                    Some(r) => r.created_via = rule.created_via.clone(),
                    None => entry.rules.push(rule.clone()),
                }
            }
            Ok(fresh.clone())
        })
    }

    /// Loads, changes and saves the policy under its lock (`config::update_toml`).
    pub fn update<T>(paths: &Paths, f: impl FnOnce(&mut Policy) -> Result<T>) -> Result<T> {
        crate::config::update_toml(&paths.policy_file(), f)
    }

    /// The mode sandboxes run under. Without one (a start asks for it first), policy.toml was lost
    /// while a sandbox runs: deny, as its deny rules are gone too.
    pub fn current_mode(&self) -> Mode {
        self.mode.unwrap_or(Mode::DenyAll)
    }

    fn rules_mut(&mut self, sandbox: Option<&str>) -> &mut Vec<Rule> {
        match sandbox {
            None => &mut self.rules,
            Some(s) => &mut self.sandboxes.entry(s.to_string()).or_default().rules,
        }
    }

    /// Adds a rule after validating its resources; an identical rule is reused.
    pub fn add_rule(
        &mut self,
        sandbox: Option<&str>,
        decision: Decision,
        resources: &str,
        created_via: &str,
        method: Option<String>,
        path: Option<String>,
    ) -> Result<String> {
        self.insert_rule(
            sandbox,
            decision,
            resources,
            created_via,
            method,
            path,
            None,
        )
        .map(|(id, _)| id)
    }

    /// `add_rule` with a `query` (as `normalise_query` gives it), also saying whether this call
    /// created the rule (`false`: it was there).
    #[allow(clippy::too_many_arguments)]
    pub fn insert_rule(
        &mut self,
        sandbox: Option<&str>,
        decision: Decision,
        resources: &str,
        created_via: &str,
        method: Option<String>,
        path: Option<String>,
        query: Option<String>,
    ) -> Result<(String, bool)> {
        let parsed = rules::parse_list(resources)?;
        let resources: Vec<String> = parsed.into_iter().map(|r| r.raw).collect();
        let method = method.as_deref().and_then(normalise_methods);
        let id = rule_id(
            &id_scope(sandbox.unwrap_or("global"), created_via),
            decision,
            &resources,
            method.as_deref(),
            path.as_deref(),
            query.as_deref(),
        );
        let list = self.rules_mut(sandbox);
        if list.iter().any(|r| r.id == id) {
            return Ok((id, false));
        }
        list.push(Rule {
            id: id.clone(),
            decision,
            resources,
            created_via: created_via.to_string(),
            method,
            path,
            query,
        });
        Ok((id, true))
    }

    /// Adds a kit's rules for `sandbox`, applying `when`. Returns
    /// `(all, added)`: the ids of every rule now in place, and the subset this call created.
    /// Adding the same rules again is a no-op, so a caller rolling back removes only `added`
    /// (via `remove_rules_by_ids`), never a rule that was there before.
    /// A rule carries one path, so each path of an entry gets its own rule.
    pub fn add_kit_rules(
        &mut self,
        sandbox: &str,
        kit: &str,
        rules: &Rules,
        when: Applies,
    ) -> Result<(Vec<String>, Vec<String>)> {
        let via = format!("{}{kit}", when.via());
        let (mut all, mut added) = (Vec::new(), Vec::new());
        for (decision, list) in [
            (Decision::Allow, &rules.allow),
            (Decision::Deny, &rules.deny),
        ] {
            for n in list {
                let method = (!n.methods.is_empty()).then(|| n.methods.join(","));
                let paths: Vec<Option<String>> = if n.paths.is_empty() {
                    vec![None]
                } else {
                    n.paths.iter().cloned().map(Some).collect()
                };
                for path in paths {
                    let (id, new) = self.insert_rule(
                        Some(sandbox),
                        decision,
                        &n.host,
                        &via,
                        method.clone(),
                        path,
                        None,
                    )?;
                    // A rule in both phases applies in both. One an interrupted create left
                    // applies as this call says.
                    let old = self
                        .rules_mut(Some(sandbox))
                        .iter_mut()
                        .find(|r| r.id == id);
                    if let Some(r) = old {
                        if when == Applies::Install {
                            r.activate();
                        } else if r.is_kit_install() || r.is_pending() {
                            r.created_via = via.clone();
                        }
                    }
                    if new {
                        added.push(id.clone());
                    }
                    if !all.contains(&id) {
                        all.push(id);
                    }
                }
            }
        }
        Ok((all, added))
    }

    /// Removes the sandbox's kit rules (runtime or install phase) with these ids; a user's rule
    /// with one of them stays.
    pub fn remove_rules_by_ids(&mut self, sandbox: &str, ids: &[String]) {
        self.rules_mut(Some(sandbox))
            .retain(|r| !(ids.contains(&r.id) && r.is_kit()));
        self.prune(sandbox);
    }

    /// Ends the install phase for the sandbox's kit rules with these ids: its install rules go, and
    /// its pending ones apply.
    pub fn end_install(&mut self, sandbox: &str, ids: &[String]) {
        let list = self.rules_mut(Some(sandbox));
        list.retain(|r| !(ids.contains(&r.id) && r.is_kit_install()));
        for r in list.iter_mut().filter(|r| ids.contains(&r.id)) {
            r.activate();
        }
        self.prune(sandbox);
    }

    /// Removes rules by id, or one resource from every non-kit rule listing it (dropping emptied
    /// rules). `method` (as `normalise_methods` gives it), `path` and `query` (as `normalise_query`
    /// gives it) take the resource only from rules with those HTTP qualifiers (`policy rm
    /// --method/--path/--query`); `None` is any rule.
    pub fn remove_rules(
        &mut self,
        sandbox: Option<&str>,
        id: Option<&str>,
        resource: Option<&str>,
        method: Option<&str>,
        path: Option<&str>,
        query: Option<&str>,
    ) -> bool {
        let list = self.rules_mut(sandbox);
        let before: usize = list.iter().map(|r| r.resources.len()).sum();
        if let Some(id) = id {
            list.retain(|r| r.id != id);
        }
        if let Some(res) = resource {
            // Kit rules go with their kit, never by resource.
            for r in list.iter_mut().filter(|r| {
                !r.is_kit()
                    && method.is_none_or(|m| r.method.as_deref() == Some(m))
                    && path.is_none_or(|p| r.path.as_deref() == Some(p))
                    && query.is_none_or(|q| r.query.as_deref() == Some(q))
            }) {
                r.resources.retain(|x| !x.eq_ignore_ascii_case(res));
            }
            list.retain(|r| !r.resources.is_empty());
        }
        let after: usize = list.iter().map(|r| r.resources.len()).sum();
        if let Some(s) = sandbox {
            self.prune(s);
        }
        before != after
    }

    /// The sandbox whose kit rule `policy rm` was pointed at, by a per-kit id, the aggregated
    /// `kit:<sandbox>` id, or a resource only kit rules list. Kit rules aren't removed that way.
    pub fn kit_rule_target(
        &self,
        sandbox: Option<&str>,
        id: Option<&str>,
        resource: Option<&str>,
    ) -> Option<String> {
        let sandboxes = self
            .sandboxes
            .iter()
            .filter(|(name, _)| sandbox.is_none_or(|s| s == name.as_str()));
        for (name, sp) in sandboxes {
            if let Some(id) = id
                && (id == kit_rule_id(name)
                    || id == kit_rule_id(&format!("{name}|deny"))
                    || sp.rules.iter().any(|r| r.id == id && r.is_kit()))
            {
                return Some(name.clone());
            }
            if let (None, Some(res)) = (id, resource) {
                let lists = |kit: bool| {
                    sp.rules.iter().any(|r| {
                        r.is_kit() == kit && r.resources.iter().any(|x| x.eq_ignore_ascii_case(res))
                    })
                };
                if sandbox.is_some() && lists(true) && !lists(false) {
                    return Some(name.clone());
                }
            }
        }
        None
    }

    /// Drops a sandbox's entry once it holds nothing.
    fn prune(&mut self, sandbox: &str) {
        if self
            .sandboxes
            .get(sandbox)
            .is_some_and(|p| p.rules.is_empty())
        {
            self.sandboxes.remove(sandbox);
        }
    }

    /// Rules that apply to a sandbox, global first, with their sandbox (`None` for global).
    /// `None` gives the global rules only. A pending rule doesn't apply yet.
    pub fn rules_for<'a>(
        &'a self,
        sandbox: Option<&'a str>,
    ) -> impl Iterator<Item = (&'a Rule, Option<&'a str>)> {
        self.stored_rules(sandbox).filter(|(r, _)| !r.is_pending())
    }

    /// `rules_for`, and the pending rules.
    pub fn stored_rules<'a>(
        &'a self,
        sandbox: Option<&'a str>,
    ) -> impl Iterator<Item = (&'a Rule, Option<&'a str>)> {
        let own = sandbox.and_then(|s| Some((s, self.sandboxes.get(s)?)));
        self.rules.iter().map(|r| (r, None)).chain(
            own.into_iter()
                .flat_map(|(s, p)| p.rules.iter().map(move |r| (r, Some(s)))),
        )
    }

    /// Every rule, global first, with its sandbox (`None` for global).
    pub fn all_rules(&self) -> impl Iterator<Item = (&Rule, Option<&str>)> {
        self.rules.iter().map(|r| (r, None)).chain(
            self.sandboxes
                .iter()
                .flat_map(|(s, p)| p.rules.iter().map(move |r| (r, Some(s.as_str())))),
        )
    }

    pub fn find(&self, id: &str) -> Option<(&Rule, Option<&str>)> {
        self.all_rules().find(|(r, _)| r.id == id)
    }

    /// Copies `from`'s per-sandbox entry (its rules) to `to`, e.g. for a fork.
    /// Rule ids hash their scope, so the copies get ids derived for `to`. Replaces any existing
    /// entry for `to`; without an entry for `from` it does nothing (`to`'s entry stays).
    pub fn copy_sandbox(&mut self, from: &str, to: &str) {
        let Some(mut entry) = self.sandboxes.get(from).cloned() else {
            return;
        };
        // Install-phase rules belong to `from`'s (unfinished) create, not to the copy.
        entry.rules.retain(|r| !r.is_kit_install());
        for r in &mut entry.rules {
            r.activate();
            r.id = rule_id(
                &id_scope(to, &r.created_via),
                r.decision,
                &r.resources,
                r.method.as_deref(),
                r.path.as_deref(),
                r.query.as_deref(),
            );
        }
        self.sandboxes.insert(to.to_string(), entry);
    }

    /// `policy reset`: drops the mode and every rule.
    pub fn reset(&mut self) {
        self.mode = None;
        self.rules.clear();
        self.sandboxes.clear();
        self.dismissed.clear();
    }

    pub fn forget_sandbox(&mut self, sandbox: &str) {
        self.sandboxes.remove(sandbox);
        self.dismissed.remove(sandbox);
    }
}

#[cfg(test)]
impl Policy {
    /// Adds an allow rule for `resources` as `policy allow` does; returns its id.
    pub fn allow(&mut self, sandbox: Option<&str>, resources: &str) -> String {
        self.add_rule(sandbox, Decision::Allow, resources, "added", None, None)
            .unwrap()
    }

    /// Adds a deny rule for `resources` as `policy deny` does; returns its id.
    pub fn deny(&mut self, sandbox: Option<&str>, resources: &str) -> String {
        self.add_rule(sandbox, Decision::Deny, resources, "added", None, None)
            .unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_misspelled_name_is_refused() {
        let rule = "id = \"r\"\ndecision = \"deny\"\nresources = [\"a.com\"]\n";
        toml::from_str::<Policy>(&format!("[[rules]]\n{rule}")).unwrap();
        for bad in [
            format!("[[rule]]\n{rule}"),
            format!("[[rules]]\nsandbox = \"web\"\n{rule}"),
            format!("[[sandboxes.web.rule]]\n{rule}"),
        ] {
            let e = toml::from_str::<Policy>(&bad).unwrap_err().to_string();
            assert!(e.contains("unknown field"), "{e}");
        }
    }

    #[test]
    fn copy_sandbox_clones_rules() {
        let mut p = Policy::default();
        p.deny(Some("a"), "evil.com");
        p.copy_sandbox("a", "a-fork-1");
        assert_eq!(p.sandboxes["a-fork-1"].rules.len(), 1);
        assert_ne!(
            p.sandboxes["a-fork-1"].rules[0].id,
            p.sandboxes["a"].rules[0].id
        );
        p.copy_sandbox("none", "x");
        assert!(!p.sandboxes.contains_key("x"));
    }

    #[test]
    fn a_copied_rule_is_removed_by_its_own_id_only() {
        let mut p = Policy::default();
        p.deny(Some("a"), "evil.com");
        p.copy_sandbox("a", "a-fork-1");
        let copy_id = p.sandboxes["a-fork-1"].rules[0].id.clone();
        let parent_id = p.sandboxes["a"].rules[0].id.clone();
        // The parent's id doesn't name the copy's rule.
        assert!(!p.remove_rules(Some("a-fork-1"), Some(&parent_id), None, None, None, None));
        assert!(p.remove_rules(Some("a-fork-1"), Some(&copy_id), None, None, None, None));
        assert!(!p.sandboxes.contains_key("a-fork-1"));
        assert_eq!(p.sandboxes["a"].rules.len(), 1);
        assert_eq!(p.sandboxes["a"].rules[0].id, parent_id);
    }

    #[test]
    fn copy_sandbox_replaces_the_target() {
        let mut p = Policy::default();
        p.deny(Some("a"), "new.com");
        p.deny(Some("b"), "old.com");
        p.copy_sandbox("a", "b");
        assert_eq!(p.sandboxes["b"].rules.len(), 1, "replaced, not merged");
        assert_eq!(p.sandboxes["b"].rules[0].resources, ["new.com"]);
    }

    /// A create changes the policy in memory and saves late: what another command saved meanwhile
    /// stays.
    #[test]
    fn save_rules_keeps_what_was_saved_meanwhile() {
        let (_d, paths) = crate::config::test_paths();
        let mut mine = Policy::load(&paths).unwrap();
        let id = mine.deny(Some("new"), "a.com");
        let mut theirs = Policy::load(&paths).unwrap();
        let other = theirs.allow(None, "b.com");
        theirs.save(&paths).unwrap();
        let saved = mine
            .save_rules(&paths, "new", std::slice::from_ref(&id))
            .unwrap();
        assert_eq!(saved, Policy::load(&paths).unwrap());
        assert!(saved.find(&id).is_some() && saved.find(&other).is_some());
    }

    /// An install rule an interrupted `kit add` left becomes the runtime rule it now is.
    #[test]
    fn save_rules_updates_the_phase_of_a_leftover_rule() {
        let (_d, paths) = crate::config::test_paths();
        let rules = Rules {
            allow: vec![net("h.com", &[], &[])],
            deny: vec![],
        };
        let mut p = Policy::load(&paths).unwrap();
        p.add_kit_rules("s", "k", &rules, Applies::Install).unwrap();
        p.save(&paths).unwrap();
        let ids = p
            .add_kit_rules("s", "k", &rules, Applies::Pending)
            .unwrap()
            .0;
        let mut saved = p.save_rules(&paths, "s", &ids).unwrap();
        saved.end_install("s", &ids);
        assert_eq!(saved.find(&ids[0]).unwrap().0.created_via, "kit:k");
    }

    /// Only the rules this command added go in: one another command removed meanwhile stays gone.
    #[test]
    fn save_rules_does_not_bring_back_a_removed_rule() {
        let (_d, paths) = crate::config::test_paths();
        let mut p = Policy::load(&paths).unwrap();
        let old = p.deny(Some("s"), "old.com");
        p.save(&paths).unwrap();
        let mut mine = Policy::load(&paths).unwrap();
        let new = mine.deny(Some("s"), "new.com");
        Policy::update(&paths, |p| {
            p.remove_rules(Some("s"), Some(&old), None, None, None, None);
            Ok(())
        })
        .unwrap();
        let saved = mine
            .save_rules(&paths, "s", std::slice::from_ref(&new))
            .unwrap();
        assert!(saved.find(&new).is_some());
        assert!(saved.find(&old).is_none(), "resurrected");
    }

    #[test]
    fn missing_file_is_default_and_round_trips() {
        let (_d, paths) = crate::config::test_paths();
        let mut p = Policy::load(&paths).unwrap();
        assert_eq!(p, Policy::default());
        p.mode = Some(Mode::Balanced);
        let id = p.allow(None, "api.x.com, *.y.com");
        p.deny(Some("claude-repo"), "10.0.0.0/8");
        p.save(&paths).unwrap();
        let back = Policy::load(&paths).unwrap();
        assert_eq!(back, p);
        assert!(id.starts_with("r-"));
        let text = std::fs::read_to_string(paths.policy_file()).unwrap();
        assert!(text.contains("mode = \"balanced\""), "{text}");
    }

    #[test]
    fn save_writes_through_a_symlinked_policy_file() {
        let (d, paths) = crate::config::test_paths();
        let real = d.path().join("dotfiles-policy.toml");
        std::fs::write(&real, "").unwrap();
        std::os::unix::fs::symlink(&real, paths.policy_file()).unwrap();
        let p = Policy {
            mode: Some(Mode::DenyAll),
            ..Default::default()
        };
        p.save(&paths).unwrap();
        let link = std::fs::symlink_metadata(paths.policy_file()).unwrap();
        assert!(link.file_type().is_symlink());
        assert!(std::fs::read_to_string(&real).unwrap().contains("deny-all"));
        assert_eq!(Policy::load(&paths).unwrap(), p);
    }

    #[test]
    fn without_a_mode_everything_is_denied() {
        let mut p = Policy::default();
        assert_eq!(p.current_mode(), Mode::DenyAll);
        p.mode = Some(Mode::Balanced);
        assert_eq!(p.current_mode(), Mode::Balanced);
    }

    #[test]
    fn add_validates_dedupes_and_removes() {
        let mut p = Policy::default();
        assert!(
            p.add_rule(None, Decision::Allow, "*", "added", None, None)
                .is_err()
        );
        let a = p.allow(None, "a.com,b.com");
        let again = p.allow(None, "a.com,b.com");
        assert_eq!(a, again);
        assert_eq!(p.rules.len(), 1);
        assert!(p.remove_rules(None, None, Some("a.com"), None, None, None));
        // HTTP qualifiers pick one of a resource's rules.
        for (method, path) in [(Some("post,get"), Some("/v1/**")), (None, None)] {
            let (m, pa) = (method.map(String::from), path.map(String::from));
            p.add_rule(None, Decision::Allow, "h.com", "added", m, pa)
                .unwrap();
        }
        let n = p.rules.len();
        assert!(!p.remove_rules(None, None, Some("h.com"), Some("GET"), None, None));
        // No method is no rule's methods, never "any rule".
        assert!(!p.remove_rules(None, None, Some("h.com"), Some(""), None, None));
        assert!(!p.remove_rules(None, None, Some("h.com"), None, Some("/v2"), None));
        assert!(p.remove_rules(
            None,
            None,
            Some("h.com"),
            Some("GET,POST"),
            Some("/v1/**"),
            None
        ));
        assert_eq!(p.rules.len(), n - 1);
        assert!(
            p.rules
                .iter()
                .any(|r| r.resources == ["h.com"] && r.method.is_none())
        );
        assert!(p.remove_rules(None, None, Some("h.com"), None, None, None));
        assert_eq!(p.rules[0].resources, vec!["b.com"]);
        assert!(p.remove_rules(None, Some(&a), None, None, None, None));
        assert!(p.rules.is_empty());
    }

    #[test]
    fn method_and_path_make_a_distinct_rule() {
        let mut p = Policy::default();
        let plain = p.allow(None, "a.com");
        // Ids of rules without qualifiers don't change.
        assert_eq!(
            plain,
            rule_id(
                "global",
                Decision::Allow,
                &["a.com".into()],
                None,
                None,
                None
            )
        );
        assert_eq!(plain, "r-38093da7");
        let get = p
            .add_rule(
                None,
                Decision::Allow,
                "a.com",
                "added",
                Some("GET".into()),
                None,
            )
            .unwrap();
        let path = p
            .add_rule(
                None,
                Decision::Allow,
                "a.com",
                "added",
                None,
                Some("/v1".into()),
            )
            .unwrap();
        assert_ne!(plain, get);
        assert_ne!(plain, path);
        assert_ne!(get, path);
        assert_eq!(p.rules.len(), 3);
        assert_eq!(p.rules[1].method.as_deref(), Some("GET"));
        let again = p
            .add_rule(
                None,
                Decision::Allow,
                "a.com",
                "added",
                Some("GET".into()),
                None,
            )
            .unwrap();
        assert_eq!(again, get);
        assert_eq!(p.rules.len(), 3);
    }

    #[test]
    fn methods_are_normalised_so_rules_dedupe() {
        let mut p = Policy::default();
        let a = p
            .add_rule(
                None,
                Decision::Allow,
                "a.com",
                "added",
                Some("get, POST".into()),
                None,
            )
            .unwrap();
        let b = p
            .add_rule(
                None,
                Decision::Allow,
                "a.com",
                "added",
                Some("POST,GET,get".into()),
                None,
            )
            .unwrap();
        assert_eq!(a, b);
        assert_eq!(p.rules.len(), 1);
        assert_eq!(p.rules[0].method.as_deref(), Some("GET,POST"));
    }

    #[test]
    fn reset_clears_the_mode_and_every_rule() {
        let mut p = Policy {
            mode: Some(Mode::Balanced),
            ..Default::default()
        };
        p.allow(None, "g.com");
        p.allow(Some("s1"), "s.com");
        p.allow(Some("s2"), "t.com");
        p.reset();
        assert_eq!(p, Policy::default());
    }

    #[test]
    fn rules_for_sandbox_and_forget() {
        let mut p = Policy::default();
        p.allow(None, "g.com");
        p.allow(Some("s1"), "s.com");
        let scopes: Vec<Option<&str>> = p.rules_for(Some("s1")).map(|(_, s)| s).collect();
        assert_eq!(scopes, [None, Some("s1")]);
        assert_eq!(p.rules_for(Some("other")).count(), 1);
        assert_eq!(p.rules_for(None).count(), 1);
        let id = p.sandboxes["s1"].rules[0].id.clone();
        assert_eq!(p.find(&id).unwrap().1, Some("s1"));
        p.forget_sandbox("s1");
        assert!(p.sandboxes.is_empty());
    }

    #[test]
    fn removing_from_an_unknown_sandbox_leaves_no_entry() {
        let mut p = Policy::default();
        assert!(!p.remove_rules(Some("ghost"), None, Some("a.com"), None, None, None));
        assert!(p.sandboxes.is_empty());
    }

    fn net(host: &str, methods: &[&str], paths: &[&str]) -> crate::kits::model::NetRule {
        crate::kits::model::NetRule {
            host: host.into(),
            methods: methods.iter().map(|s| s.to_string()).collect(),
            paths: paths.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn kit_rules_are_tagged_distinct_and_idempotent() {
        let mut p = Policy::default();
        let user = p
            .add_rule(Some("sb"), Decision::Allow, "a.com", "added", None, None)
            .unwrap();
        let rules = Rules {
            allow: vec![
                net("a.com", &[], &[]),
                net("b.com", &["get", "post"], &["/x", "/y"]),
            ],
            deny: vec![net("bad.com", &[], &[])],
        };
        let (all, added) = p
            .add_kit_rules("sb", "gh", &rules, Applies::Runtime)
            .unwrap();
        // a.com, b.com x 2 paths, bad.com
        assert_eq!((all.len(), added.len()), (4, 4));
        assert!(!all.contains(&user), "kit id differs from the user's rule");
        let sb = &p.sandboxes["sb"].rules;
        assert_eq!(sb.len(), 5);
        assert!(
            sb.iter()
                .filter(|r| r.is_kit())
                .all(|r| r.created_via == "kit:gh")
        );
        assert_eq!(sb[0].source(), "local");
        let b = sb.iter().find(|r| r.path.as_deref() == Some("/y")).unwrap();
        assert_eq!(b.method.as_deref(), Some("GET,POST"));

        // Again: same ids, nothing new, no duplicates.
        let (all2, added2) = p
            .add_kit_rules("sb", "gh", &rules, Applies::Runtime)
            .unwrap();
        assert_eq!((all2, added2.len()), (all.clone(), 0));
        assert_eq!(p.sandboxes["sb"].rules.len(), 5);

        p.remove_rules_by_ids("sb", &all);
        assert_eq!(p.sandboxes["sb"].rules.len(), 1);
        assert_eq!(p.sandboxes["sb"].rules[0].id, user);
        // Only kit rules go by id this way.
        p.remove_rules_by_ids("sb", std::slice::from_ref(&user));
        assert_eq!(p.sandboxes["sb"].rules[0].id, user);
    }

    #[test]
    fn install_rules_apply_while_stored_and_are_not_forked() {
        let mut p = Policy {
            mode: Some(Mode::DenyAll),
            ..Default::default()
        };
        let rules = |h: &str| Rules {
            allow: vec![net(h, &[], &[])],
            deny: vec![],
        };
        p.add_kit_rules("sb", "gh", &rules("run.kit.com"), Applies::Runtime)
            .unwrap();
        let (_, install) = p
            .add_kit_rules("sb", "gh", &rules("pkg.kit.com"), Applies::Install)
            .unwrap();
        // The same host for install as for runtime is the runtime rule.
        let (_, dup) = p
            .add_kit_rules("sb", "gh", &rules("run.kit.com"), Applies::Install)
            .unwrap();
        assert!(dup.is_empty());
        let r = p.find(&install[0]).unwrap().0;
        assert_eq!(
            (r.created_via.as_str(), r.source()),
            ("kit-install:gh", "kit")
        );
        // In effect while stored, for every consumer.
        let net = format!("{:?}", compile::network(&p, "sb", &[], false, false));
        assert!(
            net.contains("run.kit.com") && net.contains("pkg.kit.com"),
            "{net}"
        );
        assert!(compile::check(&p, Some("sb"), &[], None, "pkg.kit.com").allowed);
        p.copy_sandbox("sb", "fork");
        assert!(
            p.sandboxes["fork"]
                .rules
                .iter()
                .all(|r| !r.is_kit_install())
        );
        // A runtime rule an interrupted create left as an install rule is a runtime one again.
        let (_, again) = p
            .add_kit_rules("sb", "gh", &rules("pkg.kit.com"), Applies::Runtime)
            .unwrap();
        assert!(again.is_empty());
        assert_eq!(p.find(&install[0]).unwrap().0.created_via, "kit:gh");
        p.forget_sandbox("sb");
        assert!(!p.sandboxes.contains_key("sb"));
    }

    /// tck: network-policy@1/runtime-phase-scoped, network-policy@1/runtime-deny-phase-scoped
    #[test]
    fn runtime_rules_wait_for_the_install_to_end() {
        let mut p = Policy {
            mode: Some(Mode::DenyAll),
            ..Default::default()
        };
        let install = Rules {
            allow: vec![net("both.com", &[], &[]), net("pkg.com", &[], &[])],
            deny: vec![],
        };
        let runtime = Rules {
            allow: vec![net("both.com", &[], &[]), net("run.com", &[], &[])],
            deny: vec![net("pkg.com", &[], &[])],
        };
        let mut ids = p
            .add_kit_rules("sb", "k", &runtime, Applies::Pending)
            .unwrap()
            .0;
        ids.extend(
            p.add_kit_rules("sb", "k", &install, Applies::Install)
                .unwrap()
                .0,
        );
        let open = |p: &Policy| {
            ["both.com", "pkg.com", "run.com"]
                .map(|h| compile::check(p, Some("sb"), &[], None, h).allowed)
        };
        assert_eq!(open(&p), [true, true, false]);
        // A fork has no install to wait for.
        p.copy_sandbox("sb", "fork");
        assert!(compile::check(&p, Some("fork"), &[], None, "run.com").allowed);
        p.end_install("sb", &ids);
        assert_eq!(open(&p), [true, false, true]);
        assert!(
            p.sandboxes["sb"]
                .rules
                .iter()
                .all(|r| r.created_via == "kit:k")
        );
    }

    /// smolvm can't lift a running machine's allow list, so a pending allow of everything opens
    /// smolvm's network at once, while bento's own verdict waits. A pending deny of an address is
    /// fixed at create.
    #[test]
    fn what_smolvm_cannot_change_live_is_set_from_the_start() {
        let mut p = Policy {
            mode: Some(Mode::DenyAll),
            ..Default::default()
        };
        let runtime = Rules {
            allow: vec![net("**", &[], &[])],
            deny: vec![net("10.0.0.0/8", &[], &[])],
        };
        p.add_kit_rules("sb", "k", &runtime, Applies::Pending)
            .unwrap();
        assert_eq!(
            compile::network(&p, "sb", &[], false, true),
            crate::smolvm::NetworkSpec::Open
        );
        assert!(!compile::decide(&p, "sb", &[], false, "any.com").allowed);
        assert!(compile::deny_cidrs(&p, "sb", false).contains(&"10.0.0.0/8".to_string()));
    }

    #[test]
    fn rm_by_resource_leaves_kit_rules_alone() {
        let mut p = Policy::default();
        p.add_rule(Some("sb"), Decision::Allow, "x.com", "added", None, None)
            .unwrap();
        let rules = Rules {
            allow: vec![net("x.com", &[], &[])],
            deny: vec![],
        };
        p.add_kit_rules("sb", "gh", &rules, Applies::Runtime)
            .unwrap();
        assert!(p.kit_rule_target(Some("sb"), None, Some("x.com")).is_none());
        assert!(p.remove_rules(Some("sb"), None, Some("x.com"), None, None, None));
        let left: Vec<_> = p.rules_for(Some("sb")).collect();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].0.created_via, "kit:gh");
        assert_eq!(left[0].0.resources, ["x.com"]);
    }

    #[test]
    fn kit_rules_apply_to_their_sandbox_and_a_user_deny_wins() {
        let mut p = Policy {
            mode: Some(Mode::DenyAll),
            ..Default::default()
        };
        let rules = Rules {
            allow: vec![net("api.kit.com", &[], &[])],
            deny: vec![],
        };
        p.add_kit_rules("sb", "gh", &rules, Applies::Runtime)
            .unwrap();
        let spec = |sb: &str| format!("{:?}", compile::network(&p, sb, &[], false, false));
        assert!(spec("sb").contains("api.kit.com"));
        assert!(!spec("other").contains("api.kit.com"));
        assert!(compile::check(&p, Some("sb"), &[], None, "api.kit.com").allowed);
        assert!(!compile::check(&p, Some("other"), &[], None, "api.kit.com").allowed);

        p.deny(Some("sb"), "api.kit.com");
        assert!(!compile::check(&p, Some("sb"), &[], None, "api.kit.com").allowed);
    }
}
