//! One `sbxenv.yaml`: read and tokenize, substitute references, make paths absolute, type-check.
//!
//! References (`${{ ... }}`) are swapped for tokens before parsing, so the YAML parser sees plain
//! words in every context. `expand` puts the text back, after the arg values are known.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use super::lifecycle::Phase;
use anyhow::{Context, Result, bail};
use regex_lite::Regex;
use serde::Deserialize;
use serde::de::{self, DeserializeOwned, Deserializer, Visitor};
use serde_json::{Map, Value};
use serde_saphyr::Spanned;

const ESCAPE: &str = "__sbxenv_esc__";

static REF: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\$\{\{\s*([^}]*?)\s*\}\}").unwrap());
// What may precede a plain scalar that is a whole value: `key: ` or `- `, never a quote.
static BEFORE_OK: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"^\s*(?:-\s+)*(?:[^\s"'\-#][^"']*:\s+)?$"#).unwrap());
static TOKEN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"__sbxenv_(?:ref_(\d+)|esc)__").unwrap());

/// One file, read and tokenized; references not yet substituted.
pub struct RawFile {
    pub path: PathBuf,
    pub dir: PathBuf,
    pub value: Value,
    refs: Vec<Ref>,
}

struct Ref {
    expr: String,
    line: usize,
    /// The whole value of a plain (unquoted) `key:` or `- ` scalar.
    alone: bool,
}

#[derive(Deserialize, Default, Clone, Debug)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ArgDecl {
    #[serde(default, deserialize_with = "opt_text")]
    pub default: Option<String>,
    pub required: Option<bool>,
    #[serde(default, deserialize_with = "opt_text")]
    pub description: Option<String>,
    #[serde(default, deserialize_with = "opt_text_list")]
    pub r#enum: Option<Vec<String>>,
    #[serde(default, deserialize_with = "opt_text")]
    pub pattern: Option<String>,
}

/// The typed file. Every field optional (required ones are checked after merging). Text fields
/// take any YAML scalar: `PORT: 8080` and `DEBUG: on` are the strings "8080" and "on".
#[derive(Deserialize, Default, Debug)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EnvFile {
    #[serde(default, deserialize_with = "opt_text")]
    pub schema_version: Option<String>,
    #[serde(default, deserialize_with = "opt_text")]
    pub name: Option<String>,
    #[serde(default, deserialize_with = "opt_text")]
    pub agent: Option<String>,
    pub args: Option<BTreeMap<String, ArgDecl>>,
    pub kits: Option<Vec<KitEntry>>,
    pub workspace: Option<Workspace>,
    pub additional_workspaces: Option<Vec<ExtraWorkspace>>,
    #[serde(default, deserialize_with = "opt_text_map")]
    pub env: Option<BTreeMap<String, String>>,
    pub ports: Option<Vec<Port>>,
    /// Sandbox path to host directory.
    #[serde(default, deserialize_with = "opt_text_map")]
    pub mounts: Option<BTreeMap<String, String>>,
    pub secrets: Option<BTreeMap<String, SecretDecl>>,
    pub sandbox_options: Option<SandboxOptions>,
    /// What `env run` launches in place of the agent's own program.
    #[serde(default, deserialize_with = "opt_text_list")]
    pub entrypoint: Option<Vec<String>>,
    /// The arguments `env run` launches the program with.
    #[serde(default, deserialize_with = "opt_text_list")]
    pub cmd: Option<Vec<String>>,
    pub lifecycle: Option<Lifecycle>,
    /// Registry host to its login.
    pub registries: Option<BTreeMap<String, RegistryDecl>>,
    /// Service name to the domains its credential may be sent to.
    pub bindings: Option<BTreeMap<String, Binding>>,
    pub mcp: Option<McpDecl>,
}

/// Which domains a service's credential may be sent to, by kind of credential.
#[derive(Deserialize, Debug, Clone, Default, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Binding {
    pub api_key: Option<Domains>,
    pub oauth: Option<Domains>,
}

impl Binding {
    /// The API-key and OAuth domains, each in the file's order.
    pub fn domains(&self) -> (Vec<String>, Vec<String>) {
        let list = |d: &Option<Domains>| {
            d.as_ref()
                .and_then(|d| d.domains.clone())
                .unwrap_or_default()
        };
        (list(&self.api_key), list(&self.oauth))
    }
}

#[derive(Deserialize, Debug, Clone, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Domains {
    #[serde(default, deserialize_with = "opt_text_list")]
    pub domains: Option<Vec<String>>,
}

#[derive(Deserialize, Debug, Clone, Default)]
#[serde(deny_unknown_fields)]
pub struct McpDecl {
    #[serde(default)]
    pub servers: Vec<McpServerDecl>,
}

/// An MCP server: reached at `url`, or run as `command` (which sbx runs on the host).
#[derive(Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct McpServerDecl {
    #[serde(deserialize_with = "text")]
    pub name: String,
    #[serde(default, deserialize_with = "opt_text")]
    pub url: Option<String>,
    #[serde(default, deserialize_with = "opt_text")]
    pub command: Option<String>,
    #[serde(default, deserialize_with = "opt_text_list")]
    pub args: Option<Vec<String>>,
}

/// Commands that run on the host, with the user's privileges.
#[derive(Deserialize, Default, Debug, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Lifecycle {
    /// Every `env create` and `env run`, before anything else.
    #[serde(default)]
    pub initialize: Vec<HostCommand>,
    /// After a new sandbox is created.
    #[serde(default)]
    pub post_create: Vec<HostCommand>,
    /// `env rm`, before anything is removed.
    #[serde(default)]
    pub pre_remove: Vec<HostCommand>,
}

impl Lifecycle {
    /// The three phases with their commands, in the order they run.
    pub fn phases(&self) -> [(Phase, &[HostCommand]); 3] {
        [
            (Phase::Initialize, &self.initialize),
            (Phase::PostCreate, &self.post_create),
            (Phase::PreRemove, &self.pre_remove),
        ]
    }

    pub fn commands_mut(&mut self) -> impl Iterator<Item = &mut HostCommand> {
        let phases = [
            &mut self.initialize,
            &mut self.post_create,
            &mut self.pre_remove,
        ];
        phases.into_iter().flatten()
    }
}

#[derive(Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HostCommand {
    #[serde(default, deserialize_with = "opt_text")]
    pub name: Option<String>,
    #[serde(deserialize_with = "text")]
    pub command: String,
    /// Absolute once loaded; the project directory when not given.
    #[serde(default, deserialize_with = "opt_text")]
    pub workdir: Option<String>,
    /// As written (`90s`, `5m`).
    #[serde(default, deserialize_with = "opt_text")]
    pub timeout: Option<String>,
}

/// A registry login: a required password or token, and an optional user name.
#[derive(Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RegistryDecl {
    pub username: Option<SecretDecl>,
    pub secret: SecretDecl,
}

/// A kit source, or `{source, args}`.
#[derive(Debug)]
pub enum KitEntry {
    Source(String),
    Pinned(PinnedKit),
}

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct PinnedKit {
    #[serde(deserialize_with = "text")]
    pub source: String,
    #[serde(default, deserialize_with = "opt_text_map")]
    pub args: Option<BTreeMap<String, String>>,
}

/// A path, or `{path, clone}`.
#[derive(Debug)]
pub enum Workspace {
    Path(String),
    Object(WorkspaceObject),
}

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceObject {
    #[serde(deserialize_with = "text")]
    pub path: String,
    pub clone: Option<bool>,
}

#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExtraWorkspace {
    #[serde(deserialize_with = "text")]
    pub path: String,
    /// Where it's mounted in the sandbox: absolute, without `:`. Else at `path`.
    #[serde(default, deserialize_with = "opt_text")]
    pub target: Option<String>,
    pub read_only: Option<bool>,
}

#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Port {
    pub sandbox: u16,
    pub host: Option<u16>,
    #[serde(default, deserialize_with = "opt_text")]
    pub protocol: Option<String>,
    #[serde(rename = "hostIP", default, deserialize_with = "opt_text")]
    pub host_ip: Option<String>,
}

impl Port {
    /// The protocol as sbx names it: as written, else `tcp4`, or `tcp6` for an IPv6 host IP.
    pub fn protocol_name(&self) -> &str {
        match &self.protocol {
            Some(p) => p,
            None if self.host_ip.as_deref().is_some_and(|ip| ip.contains(':')) => "tcp6",
            None => "tcp4",
        }
    }
}

#[derive(Deserialize, Clone)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SecretDecl {
    #[serde(default, deserialize_with = "opt_text")]
    pub value: Option<String>,
    #[serde(default, deserialize_with = "opt_text")]
    pub r#ref: Option<String>,
    #[serde(default, deserialize_with = "opt_text")]
    pub command: Option<String>,
    pub snapshot: Option<bool>,
    #[serde(default, deserialize_with = "opt_text")]
    pub refresh: Option<String>,
    #[serde(default, deserialize_with = "opt_text")]
    pub backend: Option<String>,
    pub no_verify: Option<bool>,
}

impl SecretDecl {
    /// How many of `value`, `ref` and `command` are set (a valid declaration has one).
    pub fn source_count(&self) -> usize {
        [
            self.value.is_some(),
            self.r#ref.is_some(),
            self.command.is_some(),
        ]
        .into_iter()
        .filter(|set| *set)
        .count()
    }
}

/// Like the derived one, but a literal `value` is never shown.
impl std::fmt::Debug for SecretDecl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretDecl")
            .field("value", &self.value.as_ref().map(|_| "<redacted>"))
            .field("ref", &self.r#ref)
            .field("command", &self.command)
            .field("snapshot", &self.snapshot)
            .field("refresh", &self.refresh)
            .field("backend", &self.backend)
            .field("no_verify", &self.no_verify)
            .finish()
    }
}

#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SandboxOptions {
    #[serde(default, deserialize_with = "opt_text")]
    pub template: Option<String>,
    #[serde(default, deserialize_with = "opt_text")]
    pub memory: Option<String>,
    pub cpus: Option<u32>,
    #[serde(default, deserialize_with = "opt_text")]
    pub pull_policy: Option<String>,
    pub profile: Option<Value>,
    #[serde(default, deserialize_with = "opt_text")]
    pub skills: Option<String>,
    pub display: Option<Value>,
    pub gpu: Option<bool>,
    pub usb: Option<Value>,
    pub fuse: Option<bool>,
    pub writable_env_files: Option<bool>,
    /// Disk sizes such as `20g`: the root filesystem's changes (smolvm `--overlay`), and Docker's
    /// data and a clone's workspace (both on smolvm's storage disk, `--storage`).
    #[serde(default, deserialize_with = "opt_text")]
    pub root_size: Option<String>,
    #[serde(default, deserialize_with = "opt_text")]
    pub docker_size: Option<String>,
    #[serde(default, deserialize_with = "opt_text")]
    pub cloned_workspace_size: Option<String>,
}

/// A YAML scalar as text: a string as is, a number or bool as written (`parse_yaml`). Null and collections are
/// errors that never show the value.
struct Text(String);

impl<'de> Deserialize<'de> for Text {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = Text;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a string")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Text, E> {
                Ok(Text(v.to_string()))
            }
            fn visit_bool<E: de::Error>(self, v: bool) -> Result<Text, E> {
                Ok(Text(v.to_string()))
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Text, E> {
                Ok(Text(v.to_string()))
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Text, E> {
                Ok(Text(v.to_string()))
            }
            fn visit_f64<E: de::Error>(self, v: f64) -> Result<Text, E> {
                Ok(Text(v.to_string()))
            }
        }
        d.deserialize_any(V)
    }
}

fn text<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    Text::deserialize(d).map(|t| t.0)
}

fn opt_text<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    Ok(Option::<Text>::deserialize(d)?.map(|t| t.0))
}

fn opt_text_list<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<String>>, D::Error> {
    let list = Option::<Vec<Text>>::deserialize(d)?;
    Ok(list.map(|l| l.into_iter().map(|t| t.0).collect()))
}

fn opt_text_map<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<Option<BTreeMap<String, String>>, D::Error> {
    let map = Option::<BTreeMap<String, Text>>::deserialize(d)?;
    Ok(map.map(|m| m.into_iter().map(|(k, t)| (k, t.0)).collect()))
}

/// Reads a string or an object; the object's own errors (an unknown field) come through as they
/// are, which an untagged enum would hide.
fn text_or<'de, D: Deserializer<'de>, T: DeserializeOwned>(
    d: D,
) -> Result<std::result::Result<String, T>, D::Error> {
    let v = Value::deserialize(d)?;
    if v.is_object() {
        serde_json::from_value(v)
            .map(Err)
            .map_err(de::Error::custom)
    } else {
        text(v).map(Ok).map_err(de::Error::custom)
    }
}

impl<'de> Deserialize<'de> for KitEntry {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Ok(match text_or(d)? {
            Ok(s) => KitEntry::Source(s),
            Err(p) => KitEntry::Pinned(p),
        })
    }
}

impl<'de> Deserialize<'de> for Workspace {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Ok(match text_or(d)? {
            Ok(s) => Workspace::Path(s),
            Err(o) => Workspace::Object(o),
        })
    }
}

/// YAML 1.2 (as sbx's Go parser): only `true` and `false` are booleans; `yes`, `on` are text.
/// A number that wouldn't print as written (`3.10`, `0755`) is text too: no field takes a fraction.
/// Errors carry no snippet of the file, which may show a secret.
fn parse_yaml(text: &str) -> std::result::Result<Value, serde_saphyr::Error> {
    let options = serde_saphyr::options! { strict_booleans: true, with_snippet: false };
    let root: Option<Spanned<Node>> = serde_saphyr::from_str_with_options(text, options)?;
    Ok(root.map_or(Value::Null, |n| to_value(n, text)))
}

/// A YAML value whose numbers can be read back from the file by their position.
enum Node {
    Map(Vec<(String, Spanned<Node>)>),
    List(Vec<Spanned<Node>>),
    Number(String),
    Other(Value),
}

impl<'de> Deserialize<'de> for Node {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Node;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a YAML value")
            }
            fn visit_unit<E: de::Error>(self) -> Result<Node, E> {
                Ok(Node::Other(Value::Null))
            }
            fn visit_none<E: de::Error>(self) -> Result<Node, E> {
                Ok(Node::Other(Value::Null))
            }
            fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<Node, D::Error> {
                Node::deserialize(d)
            }
            fn visit_bool<E: de::Error>(self, v: bool) -> Result<Node, E> {
                Ok(Node::Other(v.into()))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Node, E> {
                Ok(Node::Other(v.into()))
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Node, E> {
                Ok(Node::Number(v.to_string()))
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Node, E> {
                Ok(Node::Number(v.to_string()))
            }
            fn visit_i128<E: de::Error>(self, v: i128) -> Result<Node, E> {
                Ok(Node::Number(v.to_string()))
            }
            fn visit_u128<E: de::Error>(self, v: u128) -> Result<Node, E> {
                Ok(Node::Number(v.to_string()))
            }
            fn visit_f64<E: de::Error>(self, v: f64) -> Result<Node, E> {
                Ok(Node::Number(v.to_string()))
            }
            fn visit_seq<A: de::SeqAccess<'de>>(self, mut a: A) -> Result<Node, A::Error> {
                let mut list = Vec::new();
                while let Some(x) = a.next_element()? {
                    list.push(x);
                }
                Ok(Node::List(list))
            }
            fn visit_map<A: de::MapAccess<'de>>(self, mut a: A) -> Result<Node, A::Error> {
                let mut map = Vec::new();
                while let Some(entry) = a.next_entry()? {
                    map.push(entry);
                }
                Ok(Node::Map(map))
            }
        }
        d.deserialize_any(V)
    }
}

fn to_value(n: Spanned<Node>, text: &str) -> Value {
    let span = n.defined.span();
    match n.value {
        Node::Map(m) => m.into_iter().map(|(k, v)| (k, to_value(v, text))).collect(),
        Node::List(l) => l.into_iter().map(|v| to_value(v, text)).collect(),
        Node::Other(v) => v,
        Node::Number(shown) => {
            let written = (span.byte_offset().zip(span.byte_len()))
                .and_then(|(at, len)| text.get(at as usize..(at + len) as usize))
                .map_or(shown.as_str(), str::trim);
            // Only a whole number that prints as written stays one.
            match written.parse::<i64>() {
                Ok(i) if i.to_string() == written => i.into(),
                _ => written.into(),
            }
        }
    }
}

pub fn read(path: &Path) -> Result<RawFile> {
    let path = std::path::absolute(path)?;
    let dir = path.parent().map(Path::to_path_buf).unwrap_or_default();
    let text =
        std::fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
    let (tokenized, refs) = tokenize(&text);
    let mut file = RawFile {
        path,
        dir,
        value: Value::Null,
        refs,
    };
    file.value = match parse_yaml(&tokenized) {
        Ok(Value::Null) => Value::Object(Map::new()),
        Ok(v) => v,
        // The message may quote the text; show references as written, not as tokens.
        Err(e) => bail!("{}: {}", file.name(), file.restore(&e.to_string())),
    };
    file.check_placement()?;
    Ok(file)
}

/// Replaces `$${{` and `${{ expr }}` with tokens, recording each reference.
fn tokenize(text: &str) -> (String, Vec<Ref>) {
    let escaped = text.replace("$${{", ESCAPE);
    let mut out = String::new();
    let mut refs = Vec::new();
    let mut last = 0;
    for c in REF.captures_iter(&escaped) {
        let m = c.get(0).unwrap();
        let line_start = escaped[..m.start()].rfind('\n').map_or(0, |i| i + 1);
        let line_end = escaped[m.end()..]
            .find('\n')
            .map_or(escaped.len(), |i| m.end() + i);
        let before = &escaped[line_start..m.start()];
        let after = &escaped[m.end()..line_end];
        let after_ok = after.trim().is_empty()
            || (after.starts_with(char::is_whitespace) && after.trim_start().starts_with('#'));
        out.push_str(&escaped[last..m.start()]);
        out.push_str(&format!("__sbxenv_ref_{}__", refs.len()));
        last = m.end();
        refs.push(Ref {
            expr: c[1].to_string(),
            line: escaped[..m.start()].matches('\n').count() + 1,
            alone: !before.trim().is_empty() && BEFORE_OK.is_match(before) && after_ok,
        });
    }
    out.push_str(&escaped[last..]);
    (out, refs)
}

fn has_token(s: &str) -> bool {
    s.contains("__sbxenv_ref_")
}

impl RawFile {
    fn name(&self) -> String {
        self.path.display().to_string()
    }

    /// References aren't allowed in field names or the `args:` block.
    fn check_placement(&self) -> Result<()> {
        fn walk(v: &Value, in_args: bool) -> bool {
            match v {
                Value::Object(m) => m.iter().any(|(k, x)| has_token(k) || walk(x, in_args)),
                Value::Array(a) => a.iter().any(|x| walk(x, in_args)),
                Value::String(s) => in_args && has_token(s),
                _ => false,
            }
        }
        let bad = match &self.value {
            Value::Object(m) => m.iter().any(|(k, x)| has_token(k) || walk(x, k == "args")),
            _ => false,
        };
        if bad {
            bail!(
                "{}: references aren't allowed in field names or the args: block",
                self.name()
            );
        }
        Ok(())
    }

    /// `s` with its reference tokens turned back into `${{ expr }}` text.
    pub fn restore(&self, s: &str) -> String {
        TOKEN
            .replace_all(s, |c: &regex_lite::Captures| {
                let Some(n) = c.get(1) else {
                    return "$${{".to_string();
                };
                // Token-shaped text the file itself holds, not one we made, stays as written.
                let r = n
                    .as_str()
                    .parse::<usize>()
                    .ok()
                    .and_then(|n| self.refs.get(n));
                r.map_or_else(|| c[0].to_string(), |r| format!("${{{{ {} }}}}", r.expr))
            })
            .into_owned()
    }

    /// The `args` block as written (refs aren't allowed there), or an empty map.
    pub fn args(&self) -> Result<BTreeMap<String, ArgDecl>> {
        let Some(block) = self.value.get("args") else {
            return Ok(BTreeMap::new());
        };
        let block = self.substitute(block, &BTreeMap::new(), Path::new(""))?;
        serde_json::from_value(block).map_err(|e| anyhow::anyhow!("{}: args: {e}", self.name()))
    }

    /// Substitutes references, makes relative paths absolute, and type-checks the result.
    pub fn expand(&self, args: &BTreeMap<String, String>, project_dir: &Path) -> Result<Value> {
        let mut value = self.substitute(&self.value, args, project_dir)?;
        self.blank_values(&mut value)?;
        self.absolutize(&mut value);
        self.type_check(&value)?;
        Ok(value)
    }

    fn text_of(
        &self,
        r: &Ref,
        args: &BTreeMap<String, String>,
        project_dir: &Path,
    ) -> Result<String> {
        if let Some(name) = r.expr.strip_prefix("env.args.") {
            return match args.get(name) {
                Some(v) => Ok(v.clone()),
                None => bail!(
                    "the environment references an argument it does not declare: {name} ({}:{}); every ${{{{ env.args.<name> }}}} must be declared in the file's args: block",
                    self.name(),
                    r.line
                ),
            };
        }
        match r.expr.as_str() {
            "env.projectDir" => Ok(project_dir.display().to_string()),
            "env.fileDir" => Ok(self.dir.display().to_string()),
            other => bail!(
                "{}:{}: unknown reference ${{{{ {other} }}}}; use env.args.<name>, env.projectDir or env.fileDir",
                self.name(),
                r.line
            ),
        }
    }

    fn substitute(
        &self,
        v: &Value,
        args: &BTreeMap<String, String>,
        project_dir: &Path,
    ) -> Result<Value> {
        Ok(match v {
            Value::Object(m) => Value::Object(
                m.iter()
                    .map(|(k, x)| Ok((k.clone(), self.substitute(x, args, project_dir)?)))
                    .collect::<Result<_>>()?,
            ),
            Value::Array(a) => Value::Array(
                a.iter()
                    .map(|x| self.substitute(x, args, project_dir))
                    .collect::<Result<_>>()?,
            ),
            Value::String(s) => self.substitute_str(s, args, project_dir)?,
            other => other.clone(),
        })
    }

    fn substitute_str(
        &self,
        s: &str,
        args: &BTreeMap<String, String>,
        project_dir: &Path,
    ) -> Result<Value> {
        let index =
            |c: &regex_lite::Captures| c.get(1).and_then(|n| n.as_str().parse::<usize>().ok());
        // A plain scalar that is exactly one reference becomes a number or bool when the text is
        // one; anything else stays the text as written.
        if let Some(c) = TOKEN.captures(s).filter(|c| c[0].len() == s.len())
            && let Some(r) = index(&c).and_then(|n| self.refs.get(n)).filter(|r| r.alone)
        {
            let text = self.text_of(r, args, project_dir)?;
            return Ok(match parse_yaml(&text) {
                Ok(v) if v.is_number() || v.is_boolean() => v,
                _ => Value::String(text),
            });
        }
        let mut out = String::new();
        let mut last = 0;
        for c in TOKEN.captures_iter(s) {
            let m = c.get(0).unwrap();
            out.push_str(&s[last..m.start()]);
            match index(&c).and_then(|n| self.refs.get(n)) {
                Some(r) => out.push_str(&self.text_of(r, args, project_dir)?),
                None => out.push_str("${{"),
            }
            last = m.end();
        }
        out.push_str(&s[last..]);
        Ok(Value::String(out))
    }

    /// Values that expanded to nothing, as sbx 0.54 treats them: a `kits:` entry is dropped (an env
    /// arg can add an optional kit), and a blank path is refused, since it would read as the file's
    /// own directory.
    fn blank_values(&self, value: &mut Value) -> Result<()> {
        // A workspace is a path or `{path: …}`.
        let blank = |v: &Value| v.get("path").unwrap_or(v).as_str() == Some("");
        if value.get("workspace").is_some_and(blank) {
            bail!(
                "{}: workspace: path cannot be blank; omit 'workspace:' to mount nothing",
                self.name()
            );
        }
        if let Some(Value::Array(list)) = value.get("additionalWorkspaces")
            && let Some(i) = list.iter().position(blank)
        {
            bail!(
                "{}: additionalWorkspaces[{i}]: path is required",
                self.name()
            );
        }
        if let Some(Value::Object(m)) = value.get("mounts")
            && let Some((target, _)) = m.iter().find(|(_, v)| v.as_str() == Some(""))
        {
            bail!(
                "{}: mounts source for {target:?} must be a host directory path",
                self.name()
            );
        }
        if let Some(Value::Array(list)) = value.get_mut("kits") {
            list.retain(|k| k.get("source").unwrap_or(k).as_str() != Some(""));
        }
        Ok(())
    }

    /// Relative `workspace`, `additionalWorkspaces[].path`, `mounts` host paths, lifecycle
    /// `workdir`s and local kit sources become absolute against the file's directory (symlinks
    /// are not resolved).
    fn absolutize(&self, value: &mut Value) {
        let abs = |s: &mut String| {
            if let Ok(p) = std::path::absolute(self.dir.join(&*s)) {
                *s = crate::util::clean_path(&p).display().to_string();
            }
        };
        // A kit source is local when it's a relative path, or names something beside the file
        // (sbx 0.53 reads `kits: [mykit]` as that directory).
        let local = |s: &str| {
            let relative = s == "." || s == ".." || s.starts_with("./") || s.starts_with("../");
            relative || (!s.is_empty() && self.dir.join(s).exists())
        };
        let fix = |v: &mut Value, key: &str, only_local: bool| {
            let slot = match v {
                Value::Object(m) => m.get_mut(key),
                _ => None,
            };
            if let Some(Value::String(s)) = slot
                && (!only_local || local(s))
            {
                abs(s);
            }
        };
        let Value::Object(top) = value else { return };
        match top.get_mut("workspace") {
            Some(Value::String(s)) => abs(s),
            Some(w) => fix(w, "path", false),
            None => {}
        }
        if let Some(Value::Array(list)) = top.get_mut("additionalWorkspaces") {
            list.iter_mut().for_each(|w| fix(w, "path", false));
        }
        if let Some(Value::Object(m)) = top.get_mut("mounts") {
            m.values_mut().for_each(|v| {
                if let Value::String(s) = v {
                    abs(s)
                }
            });
        }
        if let Some(Value::Object(phases)) = top.get_mut("lifecycle") {
            for phase in phases.values_mut() {
                if let Value::Array(commands) = phase {
                    commands.iter_mut().for_each(|c| fix(c, "workdir", false));
                }
            }
        }
        if let Some(Value::Array(list)) = top.get_mut("kits") {
            for k in list {
                match k {
                    Value::String(s) if local(s) => abs(s),
                    other => fix(other, "source", true),
                }
            }
        }
    }

    fn type_check(&self, value: &Value) -> Result<()> {
        let Err(e) = serde_json::from_value::<EnvFile>(value.clone()) else {
            return Ok(());
        };
        let msg = e.to_string();
        let path = culprit(value);
        if let Some(field) = msg
            .strip_prefix("unknown field `")
            .and_then(|r| r.split('`').next())
        {
            // The path runs through the field itself; name the object that has it.
            let at = path.as_deref().unwrap_or_default();
            match at.rfind(&format!(".{field}")) {
                Some(i) => bail!("{}: {}: unknown field \"{field}\"", self.name(), &at[..i]),
                None => bail!("{}: unknown field \"{field}\"", self.name()),
            }
        }
        match path {
            // serde quotes the offending value, which may be a secret.
            Some(p) if p.starts_with("secrets") || p.starts_with("registries") => {
                bail!("{}: {p}: invalid value", self.name())
            }
            Some(p) => bail!("{}: {p}: {msg}", self.name()),
            None => bail!("{}: {msg}", self.name()),
        }
    }
}

enum Seg {
    Key(String),
    Idx(usize),
}

/// The field path whose value alone makes the file fail to type-check (serde doesn't name it).
fn culprit(root: &Value) -> Option<String> {
    fn wrap(path: &[Seg], leaf: Value) -> Value {
        path.iter().rev().fold(leaf, |inner, seg| match seg {
            Seg::Key(k) => Value::Object(Map::from_iter([(k.clone(), inner)])),
            Seg::Idx(_) => Value::Array(vec![inner]),
        })
    }
    // A child on its own can lack siblings the parent requires; that isn't its fault.
    let fails = |path: &[Seg], leaf: &Value| {
        serde_json::from_value::<EnvFile>(wrap(path, leaf.clone()))
            .err()
            .is_some_and(|e| !e.to_string().starts_with("missing field"))
    };
    let mut path = Vec::new();
    let mut at = root;
    'down: loop {
        let children: Vec<(Seg, &Value)> = match at {
            Value::Object(m) => m.iter().map(|(k, x)| (Seg::Key(k.clone()), x)).collect(),
            Value::Array(a) => a
                .iter()
                .enumerate()
                .map(|(i, x)| (Seg::Idx(i), x))
                .collect(),
            _ => break,
        };
        for (seg, child) in children {
            path.push(seg);
            if fails(&path, child) {
                at = child;
                continue 'down;
            }
            path.pop();
        }
        break;
    }
    if path.is_empty() {
        return None;
    }
    let mut out = String::new();
    for seg in &path {
        match seg {
            Seg::Key(k) if out.is_empty() => out.push_str(k),
            Seg::Key(k) => out.push_str(&format!(".{k}")),
            Seg::Idx(i) => out.push_str(&format!("[{i}]")),
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn load(yaml: &str) -> (tempfile::TempDir, RawFile) {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("sbxenv.yaml");
        std::fs::write(&p, yaml).unwrap();
        let f = read(&p).unwrap();
        (d, f)
    }

    fn args(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    fn expand(yaml: &str, a: &[(&str, &str)]) -> Result<Value> {
        let (_d, f) = load(yaml);
        f.expand(&args(a), Path::new("/proj"))
    }

    /// A file can hold text shaped like a reference token; restoring it must not index past the
    /// recorded references.
    #[test]
    fn a_literal_token_in_a_file_is_left_as_written() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("sbxenv.yaml");
        std::fs::write(&path, "a: [__sbxenv_ref_7__\n").unwrap();
        let e = read(&path).err().expect("invalid YAML").to_string();
        assert!(!e.contains("${{"), "{e}");
    }

    #[test]
    fn unquoted_reference_is_typed_quoted_is_a_string() {
        let v = expand(
            "sandboxOptions:\n  cpus: ${{ env.args.n }}\n",
            &[("n", "4")],
        )
        .unwrap();
        assert_eq!(v["sandboxOptions"]["cpus"], 4);
        let v = expand("env:\n  N: \"${{ env.args.n }}\"\n", &[("n", "4")]).unwrap();
        assert_eq!(v["env"]["N"], "4");
        let e = expand(
            "sandboxOptions:\n  cpus: \"${{ env.args.n }}\"\n",
            &[("n", "4")],
        )
        .unwrap_err();
        assert!(e.to_string().contains("sandboxOptions.cpus"), "{e}");
    }

    #[test]
    fn bool_reference_is_typed() {
        let v = expand(
            "additionalWorkspaces:\n  - path: /x\n    readOnly: ${{ env.args.b }}\n",
            &[("b", "true")],
        )
        .unwrap();
        assert_eq!(v["additionalWorkspaces"][0]["readOnly"], true);
    }

    #[test]
    fn non_number_non_bool_text_is_kept_exactly() {
        for t in ["echo hi # note", "'x'", ""] {
            let v = expand("env:\n  X: ${{ env.args.c }}\n", &[("c", t)]).unwrap();
            assert_eq!(v["env"]["X"], t, "{t:?}");
        }
    }

    #[test]
    fn escapes_and_dollars_stay_literal() {
        let v = expand(
            "env:\n  LIT: \"$PATH:/x and $${{ env.args.c }}\"\n",
            &[("c", "1")],
        )
        .unwrap();
        assert_eq!(v["env"]["LIT"], "$PATH:/x and ${{ env.args.c }}");
    }

    #[test]
    fn dir_references_work_without_spaces() {
        let (d, f) = load("env:\n  A: ${{env.fileDir}}\n  B: ${{ env.projectDir }}\n");
        let v = f.expand(&args(&[]), Path::new("/proj")).unwrap();
        assert_eq!(v["env"]["A"], f.dir.display().to_string());
        assert_eq!(f.dir, std::path::absolute(d.path()).unwrap());
        assert_eq!(v["env"]["B"], "/proj");
    }

    #[test]
    fn substituted_text_is_not_expanded_again() {
        let v = expand(
            "env:\n  X: ${{ env.args.a }}\n",
            &[("a", "${{ env.args.x }}")],
        )
        .unwrap();
        assert_eq!(v["env"]["X"], "${{ env.args.x }}");
    }

    #[test]
    fn colon_in_a_substituted_plain_scalar_stays_one_string() {
        let v = expand("env:\n  X: ${{ env.args.a }}\n", &[("a", "k: v")]).unwrap();
        assert_eq!(v["env"]["X"], "k: v");
    }

    #[test]
    fn undeclared_argument_names_file_and_line() {
        let (_d, f) = load("agent: shell\nenv:\n  X: ${{ env.args.nope }}\n");
        let e = f
            .expand(&args(&[]), Path::new("/proj"))
            .unwrap_err()
            .to_string();
        assert!(
            e.starts_with("the environment references an argument it does not declare: nope ("),
            "{e}"
        );
        assert!(e.contains("sbxenv.yaml:3); every ${{ env.args.<name> }} must be declared in the file's args: block"), "{e}");
    }

    #[test]
    fn references_in_keys_or_args_are_refused() {
        for y in [
            "env:\n  ${{ env.args.k }}: v\n",
            "args:\n  x:\n    default: ${{ env.fileDir }}\n",
        ] {
            let d = tempfile::tempdir().unwrap();
            let p = d.path().join("sbxenv.yaml");
            std::fs::write(&p, y).unwrap();
            let e = read(&p).err().unwrap().to_string();
            assert!(
                e.contains("references aren't allowed in field names or the args: block"),
                "{e}"
            );
        }
    }

    #[test]
    fn unknown_reference_is_named() {
        let e = expand("env:\n  X: ${{ env.home }}\n", &[])
            .unwrap_err()
            .to_string();
        assert!(e.contains("env.home"), "{e}");
    }

    #[test]
    fn relative_paths_become_absolute() {
        let (_d, f) = load(
            "workspace: ./ws\nkits: [./k, org/k, /abs/k]\nadditionalWorkspaces:\n  - path: ../x\n",
        );
        let v = f.expand(&args(&[]), Path::new("/proj")).unwrap();
        let dir = f.dir.display().to_string();
        assert_eq!(v["workspace"], format!("{dir}/ws"));
        assert_eq!(
            v["kits"],
            serde_json::json!([format!("{dir}/k"), "org/k", "/abs/k"])
        );
        let parent = f.dir.parent().unwrap().display().to_string();
        assert_eq!(v["additionalWorkspaces"][0]["path"], format!("{parent}/x"));
    }

    /// As in sbx 0.54: a kit entry that expands to nothing (a string, or an object's `source`) is
    /// dropped, so an env arg can add an optional kit.
    #[test]
    fn an_empty_kit_entry_is_dropped() {
        let (_d, f) = load(
            "args:\n  k: {default: \"\"}\nkits:\n  - org/a\n  - ${{ env.args.k }}\n  \
             - source: ${{ env.args.k }}\n",
        );
        let v = f.expand(&args(&[("k", "")]), Path::new("/proj")).unwrap();
        assert_eq!(v["kits"], serde_json::json!(["org/a"]));
        let v = f
            .expand(&args(&[("k", "org/b")]), Path::new("/proj"))
            .unwrap();
        assert_eq!(
            v["kits"],
            serde_json::json!(["org/a", "org/b", {"source": "org/b"}])
        );
    }

    /// As in sbx 0.54: a workspace, additional workspace or mount source that expands to nothing
    /// is refused, not read as the file's own directory.
    #[test]
    fn a_blank_path_is_refused() {
        let head = "args:\n  e: {default: \"\"}\n";
        for (body, want) in [
            (
                "workspace: ${{ env.args.e }}\n",
                "workspace: path cannot be blank; omit 'workspace:' to mount nothing",
            ),
            (
                "workspace:\n  path: ${{ env.args.e }}\n",
                "workspace: path cannot be blank; omit 'workspace:' to mount nothing",
            ),
            (
                "additionalWorkspaces:\n  - path: ${{ env.args.e }}\n",
                "additionalWorkspaces[0]: path is required",
            ),
            (
                "mounts:\n  /home/agent/x: ${{ env.args.e }}\n",
                "mounts source for \"/home/agent/x\" must be a host directory path",
            ),
        ] {
            let (_d, f) = load(&format!("{head}{body}"));
            let e = f
                .expand(&args(&[("e", "")]), Path::new("/proj"))
                .unwrap_err();
            assert!(e.to_string().ends_with(want), "{body}: {e}");
        }
    }

    #[test]
    fn unknown_field_is_refused_by_name() {
        let e = expand("bogus: 1\n", &[]).unwrap_err().to_string();
        assert!(e.ends_with("unknown field \"bogus\""), "{e}");
    }

    #[test]
    fn wrong_type_names_the_field_path() {
        let e = expand("sandboxOptions:\n  cpus: lots\n", &[])
            .unwrap_err()
            .to_string();
        assert!(e.contains(": sandboxOptions.cpus: "), "{e}");
        let e = expand("ports:\n  - sandbox: 80\n  - sandbox: x\n", &[])
            .unwrap_err()
            .to_string();
        assert!(e.contains(": ports[1].sandbox: "), "{e}");
    }

    #[test]
    fn args_block_reads_declarations() {
        let (_d, f) = load("args:\n  n:\n    default: \"4\"\n    enum: [\"4\", \"8\"]\n");
        let a = f.args().unwrap();
        assert_eq!(a["n"].default.as_deref(), Some("4"));
        assert_eq!(a["n"].r#enum.as_ref().unwrap().len(), 2);
    }

    fn typed(yaml: &str, a: &[(&str, &str)]) -> Result<EnvFile> {
        Ok(serde_json::from_value(expand(yaml, a)?)?)
    }

    #[test]
    fn yaml_numbers_and_bools_fill_string_fields() {
        let f = typed(
            "schemaVersion: 1\nenv:\n  PORT: 3000\n  DEBUG: on\n  OFF: no\n  T: true\n  F: 1.5\nsandboxOptions:\n  memory: 4096\n",
            &[],
        )
        .unwrap();
        assert_eq!(f.schema_version.as_deref(), Some("1"));
        let env = f.env.unwrap();
        assert_eq!(env["PORT"], "3000");
        assert_eq!(env["DEBUG"], "on");
        assert_eq!(env["OFF"], "no");
        assert_eq!(env["T"], "true");
        assert_eq!(env["F"], "1.5");
        assert_eq!(f.sandbox_options.unwrap().memory.as_deref(), Some("4096"));
    }

    #[test]
    fn numbers_keep_their_digits() {
        let written = [
            "3.10",
            "0755",
            "0x1F",
            "1e3",
            "1_000",
            "+5",
            "-7",
            "12345678901234567890123",
        ];
        for n in written {
            let yaml = format!(
                "# é\nargs:\n  d: {{default: {n}}}\nenv:\n  A: {n}  # note\n  B: ${{{{ env.args.v }}}}\n  \
                 C: &x {n}\n  D: *x\n"
            );
            let env = typed(&yaml, &[("v", n)]).unwrap().env.unwrap();
            for k in ["A", "B", "C", "D"] {
                assert_eq!(env[k], n, "{k}");
            }
            let (_d, f) = load(&yaml);
            assert_eq!(f.args().unwrap()["d"].default.as_deref(), Some(n));
        }
    }

    #[test]
    fn errors_never_show_a_secret() {
        for yaml in [
            "registries:\n  ghcr.io:\n    secret: hunter2\n",
            "secrets:\n  github: hunter2\n",
            "secrets:\n  github:\n    value: hunter2\n  bad: [\n",
        ] {
            let d = tempfile::tempdir().unwrap();
            let p = d.path().join("sbxenv.yaml");
            std::fs::write(&p, yaml).unwrap();
            let e = read(&p).and_then(|f| f.expand(&args(&[]), Path::new("/proj")));
            let e = format!("{:#}", e.unwrap_err());
            assert!(!e.contains("hunter2"), "{e}");
            assert!(e.contains("sbxenv.yaml: "), "{e}");
        }
    }

    #[test]
    fn a_numeric_argument_default_is_text() {
        let (_d, f) = load("args:\n  n:\n    default: 4\n    enum: [4, 8]\n");
        let a = f.args().unwrap();
        assert_eq!(a["n"].default.as_deref(), Some("4"));
        assert_eq!(
            a["n"].r#enum.as_deref(),
            Some(&["4".to_string(), "8".to_string()][..])
        );
    }

    #[test]
    fn a_numeric_reference_is_text_in_env_and_a_number_in_cpus() {
        let f = typed(
            "env:\n  PORT: ${{ env.args.port }}\nsandboxOptions:\n  cpus: ${{ env.args.n }}\n",
            &[("port", "8080"), ("n", "4")],
        )
        .unwrap();
        assert_eq!(f.env.unwrap()["PORT"], "8080");
        assert_eq!(f.sandbox_options.unwrap().cpus, Some(4));
    }

    #[test]
    fn a_yes_argument_stays_text() {
        let f = typed("env:\n  X: ${{ env.args.b }}\n", &[("b", "yes")]).unwrap();
        assert_eq!(f.env.unwrap()["X"], "yes");
    }

    #[test]
    fn a_numeric_secret_value_is_text() {
        let f = typed("secrets:\n  github:\n    value: 123456789\n", &[]).unwrap();
        assert_eq!(
            f.secrets.unwrap()["github"].value.as_deref(),
            Some("123456789")
        );
    }

    #[test]
    fn debug_of_a_secret_hides_its_value() {
        let f = typed("secrets:\n  github:\n    value: ghp_dummy\n", &[]).unwrap();
        let shown = format!("{f:?}");
        assert!(!shown.contains("ghp_dummy"), "{shown}");
        assert!(shown.contains("<redacted>"), "{shown}");
    }

    #[test]
    fn secret_type_errors_do_not_show_the_value() {
        for y in [
            "secrets:\n  github:\n    snapshot: 123456789\n",
            "secrets:\n  github:\n    snapshot: \"123456789\"\n",
            "secrets:\n  github:\n    value: [123456789]\n",
        ] {
            let e = expand(y, &[]).unwrap_err().to_string();
            assert!(!e.contains("123456789"), "{e}");
            assert!(e.contains("secrets.github"), "{e}");
        }
    }

    #[test]
    fn null_in_a_string_map_is_an_error() {
        let e = expand("env:\n  X: ~\n", &[]).unwrap_err().to_string();
        assert!(e.contains("env.X: "), "{e}");
    }

    #[test]
    fn unknown_workspace_and_kit_fields_are_refused_with_their_path() {
        let e = expand("workspace:\n  path: .\n  clne: true\n", &[])
            .unwrap_err()
            .to_string();
        assert!(e.ends_with(": workspace: unknown field \"clne\""), "{e}");
        let e = expand("kits:\n  - source: org/k\n    arg: {a: 1}\n", &[])
            .unwrap_err()
            .to_string();
        assert!(e.ends_with(": kits[0]: unknown field \"arg\""), "{e}");
    }

    #[test]
    fn kit_args_may_be_numbers() {
        let f = typed("kits:\n  - source: org/k\n    args: {n: 3}\n", &[]).unwrap();
        let KitEntry::Pinned(p) = &f.kits.unwrap()[0] else {
            panic!("pinned")
        };
        assert_eq!(p.args.as_ref().unwrap()["n"], "3");
    }

    #[test]
    fn syntax_errors_show_references_as_written() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("sbxenv.yaml");
        std::fs::write(&p, "env:\n  X: ${{ env.args.a }}\n   bad: [\n").unwrap();
        let e = read(&p).err().unwrap().to_string();
        assert!(!e.contains("__sbxenv_"), "{e}");
    }
}
