//! `template`: saved templates.

use std::path::PathBuf;

use clap::{Args, Subcommand};

use super::{OutputArgs, Passthrough};

/// `bento template` (local; sbx's `--cloud` templates aren't supported).
#[derive(Debug, Subcommand)]
pub enum TemplateCmd {
    /// Save a snapshot of the sandbox as a template
    Save(TemplateSaveArgs),
    /// List templates
    #[command(visible_alias = "list")]
    Ls(TemplateLsArgs),
    /// Remove a template
    #[command(visible_aliases = ["remove", "delete"])]
    Rm(TemplateRmArgs),
    /// Load a template from a file made by `template save --output`
    Load(TemplateLoadArgs),
    /// Remove templates no sandbox was made from (with --all; templates are always tagged)
    Prune(TemplatePruneArgs),
    #[command(hide = true)]
    Inspect(Passthrough),
}

#[derive(Debug, Args)]
pub struct TemplateSaveArgs {
    #[arg(long = "capture-mode", hide = true)]
    pub capture_mode: Option<String>,
    #[arg(long, hide = true)]
    pub description: Option<String>,
    /// Sandbox to save
    pub sandbox: String,
    /// Template name, e.g. myimage:v1.0
    pub tag: String,
    /// Also export the template to a file
    #[arg(short = 'o', long)]
    pub output: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct TemplateLsArgs {
    /// Include digest-only and untagged images (every template has a tag, so this changes nothing)
    #[arg(long, short = 'a')]
    pub all: bool,
    /// Show image digests
    #[arg(long)]
    pub digests: bool,
    /// Show full image IDs
    #[arg(long = "no-trunc")]
    pub no_trunc: bool,
    #[command(flatten)]
    pub output: OutputArgs,
    /// Only display template names
    #[arg(short = 'q', long)]
    pub quiet: bool,
}

#[derive(Debug, Args)]
pub struct TemplateRmArgs {
    /// Template name or ID (prefix)
    pub name: String,
    /// Skip confirmation prompts
    #[arg(short = 'f', long)]
    pub force: bool,
    #[command(flatten)]
    pub output: OutputArgs,
}

#[derive(Debug, Args)]
pub struct TemplateLoadArgs {
    #[arg(long = "capture-mode", hide = true)]
    pub capture_mode: Option<String>,
    #[arg(long, hide = true)]
    pub description: Option<String>,
    // sbx's cloud template shape: accepted, unused locally, as there.
    #[arg(long, hide = true)]
    pub cpus: Option<u32>,
    #[arg(long = "memory-mib", hide = true)]
    pub memory_mib: Option<u64>,
    /// File made by `bento template save --output`
    pub file: PathBuf,
    /// sbx's cloud template name; refused for local templates
    #[arg(hide = true)]
    pub name: Option<String>,
}

#[derive(Debug, Args)]
pub struct TemplatePruneArgs {
    /// Also remove unused tagged templates (every template is tagged, so without it nothing goes)
    #[arg(short = 'a', long)]
    pub all: bool,
    /// List what would be removed, and remove nothing
    #[arg(long = "dry-run")]
    pub dry_run: bool,
    /// Filter: until=<timestamp|duration> (created before it)
    #[arg(long)]
    pub filter: Vec<String>,
    /// Don't ask for confirmation
    #[arg(short = 'f', long)]
    pub force: bool,
    #[command(flatten)]
    pub output: OutputArgs,
}
