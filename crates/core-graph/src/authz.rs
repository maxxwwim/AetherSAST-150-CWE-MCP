use serde::{Deserialize, Serialize};

/// Single HTTP/API route discovered in the codebase along with its resolved authorization guards.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RouteAuthEntry {
    pub method: String,
    pub path: String,
    pub group_prefix: String,
    pub handler: String,
    pub file_path: String,
    pub line_number: usize,
    pub framework: String,
    #[serde(default)]
    pub auth_guards: Vec<String>,
    #[serde(default)]
    pub is_public_exempt: bool,
    #[serde(default)]
    pub is_mutating: bool,
    #[serde(default)]
    pub is_sensitive_prefix: bool,
    #[serde(default)]
    pub is_outlier: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk_reason: Option<String>,
}

/// Aggregated authorization baseline for a normalized route group (e.g., `/api/admin`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AuthzGroupBaseline {
    pub group_prefix: String,
    pub total_routes: usize,
    pub protected_routes: usize,
    pub unprotected_routes: usize,
    pub public_exempt_routes: usize,
    #[serde(default)]
    pub dominant_guards: Vec<String>,
    pub coverage_ratio: f32,
}

/// Whole-project Route x Authorization Matrix & Orphan Endpoint Outlier Report.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct AuthzMatrixReport {
    pub total_routes: usize,
    pub protected_routes: usize,
    pub unprotected_routes: usize,
    pub public_exempt_routes: usize,
    pub orphan_outliers: usize,
    #[serde(default)]
    pub groups: Vec<AuthzGroupBaseline>,
    #[serde(default)]
    pub routes: Vec<RouteAuthEntry>,
}

impl AuthzMatrixReport {
    /// Returns only the flagged outlier / unprotected sensitive routes.
    pub fn flagged_routes(&self) -> Vec<&RouteAuthEntry> {
        self.routes.iter().filter(|r| r.is_outlier).collect()
    }
}
