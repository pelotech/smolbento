//! Hosted egress front for smolvm machines. Written to be lifted into smolvm: see the README.

pub use http::HeaderMap;
pub use smolvm_credentials::{
    CredentialPolicy, CredentialRequest, CredentialResolver, InterceptorConfig, MachineCa,
    RequestFilter, RequestInfo, ResolveError, StaticResolver, generate_placeholders,
};
pub use smolvm_protocol::credentials::host_matches;
pub use zeroize::Zeroizing;

mod ca;
mod listener;
mod name;
mod relay;
mod rules;
mod serve;

pub use ca::broad_ca;
pub use listener::activated_listener;
pub use relay::{Decide, Decision, Flow, FlowKind, GATEWAY};
pub use rules::{
    Case, HostMatch, Methods, PathGlob, Policy, QueryMatch, Refusal, RequestMatch, Rule, ValueMatch,
};
pub use serve::serve;
