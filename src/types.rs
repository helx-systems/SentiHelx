//! Core types shared across modules. Fixed contract: other modules consume these signatures.
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    Ran,
    NotRun(String),
    TimedOut(String),
    /// e.g. a network error or a 429 from the target: never counts as "check passed"
    Degraded(String),
}

/// Built only in the runner; does NOT implement Deserialize.
#[derive(Debug, Clone)]
pub struct Finding {
    pub id: String, // deterministic: "<test_id>#<n>"
    pub test_id: String,
    pub category: String,
    pub severity: Severity, // from the catalog, never from the LLM
    pub order: usize,       // position in the catalog
    pub status: Status,
    pub request: String,  // already redacted
    pub response: String, // already redacted
    pub evidence: String,
    pub fix: Option<String>,
    pub limits: Option<String>,
    pub manual_check: Option<String>,
    pub reference: Option<String>,
    /// At least one request of the check carried `[target.credential]`: its verdict is about what a logged-in
    /// client sees, not the login wall.
    pub authenticated: bool,
    /// Stable keys of each problem of a vulnerable check, sorted, without duplicates; empty otherwise. They are
    /// the contract `--baseline` compares (docs/report-schema.md): never text from the target or a random value.
    pub issues: Vec<String>,
    /// The check reached its verdict without judging everything: a problem missing from `issues` is not proof that
    /// it is gone. `TimedOut` or `Degraded` when a probe got no answer, `NotRun` when there was nothing to judge.
    /// Never written to a report.
    pub partial: Option<Status>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Label {
    Confirmed,
    LikelyFp,
    NeedsReview,
}

/// What is deserialized from the LLM response. No `severity`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LlmVerdict {
    pub finding_id: String,
    pub label: Label,
    pub rationale: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LlmResponse {
    pub verdicts: Vec<LlmVerdict>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DegradedReason {
    Missing,
    Invalid,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    Llm,
    Degraded(DegradedReason),
    LlmUnavailable,
}

#[derive(Debug, Clone)]
pub struct Verdict {
    pub finding_id: String,
    pub label: Label,
    pub rationale: String,
    pub source: Source,
}
