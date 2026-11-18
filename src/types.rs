//! Tipos núcleo compartidos (specs/02_TRD.md §2). Contrato fijo: los módulos consumen estas firmas.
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
    /// p. ej. 429 del target: nunca cuenta como "prueba superada"
    Degraded(String),
}

/// Se construye solo en el runner; NO implementa Deserialize.
#[derive(Debug, Clone)]
pub struct Finding {
    pub id: String, // determinista: "<test_id>#<n>"
    pub test_id: String,
    pub category: String,
    pub severity: Severity, // del catálogo, nunca del LLM
    pub order: usize,       // posición en el catálogo
    pub status: Status,
    pub request: String,  // ya redactado
    pub response: String, // ya redactado
    pub evidence: String,
    pub fix: Option<String>,
    pub reference: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Label {
    Confirmed,
    LikelyFp,
    NeedsReview,
}

/// Lo que se deserializa de la respuesta del LLM. Sin `severity`.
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
