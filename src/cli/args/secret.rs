//! `secret`: stored secrets and registry logins.

use clap::{Args, Subcommand};

use super::OutputArgs;

#[derive(Debug, Subcommand)]
pub enum SecretCmd {
    /// Set a secret for a built-in service (anthropic, claude, github, openai, …)
    #[command(
        after_help = "Examples:\n  bento secret set anthropic\n  bento secret set github --command 'gh auth token'\n  bento secret set openai --sandbox claude-myrepo"
    )]
    Set(SecretSetArgs),
    /// Set a secret for any host and environment variable
    SetCustom(SecretCustomArgs),
    /// List secrets (never values)
    #[command(visible_alias = "list")]
    Ls(SecretLsArgs),
    /// Remove secrets
    #[command(visible_aliases = ["remove", "delete", "unset"])]
    Rm(SecretRmArgs),
    /// Import built-in services' secrets found in your shell's environment
    #[command(
        after_help = "Examples:\n  bento secret import\n  bento secret import openai\n  bento secret import --all\n  bento secret import --dry-run"
    )]
    Import(SecretImportArgs),
}

#[derive(Debug, Args)]
pub struct SecretImportArgs {
    /// Only this service (anthropic, github, openai, …)
    pub service: Option<String>,
    /// Import everything found without asking; a stored secret is kept
    #[arg(long)]
    pub all: bool,
    /// Show what would be imported, and store nothing
    #[arg(long = "dry-run")]
    pub dry_run: bool,
    /// Replace a stored secret without asking
    #[arg(short = 'f', long)]
    pub force: bool,
}

#[derive(Debug, Default, Args)]
pub struct SecretSource {
    /// The value (prefer the prompt: values on the command line reach shell history)
    #[arg(short = 't', long = "token", alias = "value")]
    pub token: Option<String>,
    /// Read the value from stdin (one trailing newline is dropped)
    #[arg(long = "value-stdin")]
    pub value_stdin: bool,
    /// op://vault/item/field (1Password) or an AWS Secrets Manager ARN, read on the host
    #[arg(long = "ref")]
    pub reference: Option<String>,
    /// Host command whose output is the value
    #[arg(long)]
    pub command: Option<String>,
    /// When to read a --ref or --command again: after a duration, or on-demand (default: 55m)
    #[arg(long)]
    pub refresh: Option<String>,
    /// Only for this sandbox
    #[arg(long)]
    pub sandbox: Option<String>,
    /// `secret set --oauth`, which `set-custom` doesn't have.
    #[arg(skip)]
    pub login: bool,
}

#[derive(Debug, Args)]
pub struct SecretSetArgs {
    /// Service name, such as anthropic, github or openai
    pub service: Option<String>,
    #[command(flatten)]
    pub source: SecretSource,
    // Accepted as sbx does, and never read: `secret set` doesn't ask before overwriting.
    /// Overwrite an existing secret without confirmation
    #[arg(short = 'f', long)]
    pub force: bool,
    /// Use your ChatGPT subscription (openai) or Google (antigravity) one, through codex or agy on this machine
    #[arg(long)]
    pub oauth: bool,
    /// Store a pull credential for this container registry (host only, unless --sandbox or --all-sandboxes)
    #[arg(long, value_name = "HOST")]
    pub registry: Option<String>,
    /// Registry username (omit for a token-only login)
    #[arg(long)]
    pub username: Option<String>,
    /// Read the registry password or token from standard input
    #[arg(long = "password-stdin")]
    pub password_stdin: bool,
    /// Trust this exact HTTPS URL as the registry's Bearer authentication endpoint
    #[arg(long = "registry-auth-endpoint", value_name = "URL")]
    pub registry_auth_endpoint: Option<String>,
    /// With --registry: also add the login to every sandbox's registry requests
    #[arg(long = "all-sandboxes")]
    pub all_sandboxes: bool,
    #[arg(long = "no-verify", hide = true)]
    pub no_verify: bool,
    #[arg(long = "show-error", hide = true)]
    pub show_error: bool,
}

#[derive(Debug, Args)]
pub struct SecretCustomArgs {
    #[arg(long = "no-verify", hide = true)]
    pub no_verify: bool,
    #[arg(long = "show-error", hide = true)]
    pub show_error: bool,
    /// Hosts the secret is sent to (repeatable)
    #[arg(long = "host", required = true)]
    pub hosts: Vec<String>,
    /// Environment variable that holds the placeholder
    #[arg(long, required = true)]
    pub env: String,
    /// A request header the secret may be sent in (repeatable). Default: Authorization, X-Api-Key, Api-Key, X-Auth-Token, Private-Token, X-Goog-Api-Key and DD-API-KEY. Kept when omitted
    #[arg(long = "header", value_name = "NAME")]
    pub headers: Vec<String>,
    #[command(flatten)]
    pub source: SecretSource,
    #[arg(long, hide = true)]
    pub placeholder: Option<String>,
    // sbx's `--name` and `--format` take effect only with `--cloud`: accepted, unused.
    #[arg(long, hide = true)]
    pub name: Option<String>,
    #[arg(long, hide = true)]
    pub format: Option<String>,
}

#[derive(Debug, Args)]
pub struct SecretLsArgs {
    /// Only global secrets
    #[arg(short = 'g', long)]
    pub global: bool,
    /// Only list secrets for one sandbox
    #[arg(long)]
    pub sandbox: Option<String>,
    /// Filter by secret service name
    #[arg(long)]
    pub service: Option<String>,
    /// Only custom secrets whose environment variable is NAME
    #[arg(long = "env-name", value_name = "NAME")]
    pub env_name: Option<String>,
    /// Only custom secrets sent to HOST
    #[arg(long)]
    pub host: Option<String>,
    #[arg(long, hide = true)]
    pub placeholder: Option<String>,
    /// Only display secret names
    #[arg(short = 'q', long)]
    pub quiet: bool,
    #[command(flatten)]
    pub output: OutputArgs,
}

#[derive(Debug, Args)]
pub struct SecretRmArgs {
    /// Service whose secret to remove
    pub service: Option<String>,
    /// Only this sandbox's secret
    #[arg(long)]
    pub sandbox: Option<String>,
    /// Remove every secret
    #[arg(long)]
    pub all: bool,
    /// Don't ask for confirmation
    #[arg(short = 'f', long)]
    pub force: bool,
    #[arg(long, hide = true)]
    pub placeholder: Option<String>,
    /// Remove the pull credential for this container registry
    #[arg(long, value_name = "HOST")]
    pub registry: Option<String>,
    /// With --registry: the login every sandbox gets
    #[arg(long = "all-sandboxes")]
    pub all_sandboxes: bool,
}
