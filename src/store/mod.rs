//! What the compliance service reads and writes in Postgres (MAIR-498), behind a trait so that the
//! scan and the erasure are tested without a database. `pg::PgStore` is the real one: the role
//! `compliance_api` reads no personal table, only the `SECURITY DEFINER` functions of
//! Devops/Database (`repeatable/security/compliance.sql`), its journal and the erasure steps.

pub mod pg;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// A finding of the database scan: counts and locations, never a value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Finding {
    /// `retention_overdue`, `archived_overdue` or `erased_user_data`.
    pub kind: String,
    /// Table, or `table.column`.
    pub location: String,
    pub rows: i64,
    /// The rule that was broken (a period, a reason), never a value.
    pub detail: String,
}

/// Where a journal entry happened (enum `compliance_storage` of the database).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Storage {
    Database,
    Logs,
    S3,
    Redis,
    /// Only read back from the journal: the erasures of the accounts of earlier versions went through
    /// Keycloak, and the database enum keeps the value as proof.
    Keycloak,
    Resend,
    Backup,
}

/// What the service did (enum `compliance_action`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Detected,
    Masked,
    Erased,
    Failed,
}

/// One row of `compliance_journal`: never the value itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalEntry {
    pub kind: String,
    pub storage: Storage,
    pub location: String,
    pub action: Action,
    pub rows: Option<i64>,
    pub masked_excerpt: Option<String>,
    pub cause_hint: Option<String>,
    pub user_id: Option<i32>,
}

impl JournalEntry {
    #[must_use]
    pub fn finding(finding: &Finding) -> Self {
        Self {
            kind: finding.kind.clone(),
            storage: Storage::Database,
            location: finding.location.clone(),
            action: Action::Detected,
            rows: Some(finding.rows),
            masked_excerpt: None,
            cause_hint: Some(finding.detail.clone()),
            user_id: None,
        }
    }
}

/// What the erasure needs outside the database, read before the account is anonymized
/// (`fn_erasure_targets`): `None` once the account is anonymized.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ErasureTargets {
    pub email: String,
}

/// A step of the erasure of a user (`erasure_steps.step`), in the order the orchestrator runs
/// them: the steps that need the e-mail come before the database step, which clears it; the ones keyed by the user id come after.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Step {
    Resend,
    Database,
    S3,
    Redis,
    BackupKey,
}

impl Step {
    pub const ORDER: [Self; 5] = [
        Self::Resend,
        Self::Database,
        Self::S3,
        Self::Redis,
        Self::BackupKey,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Resend => "resend",
            Self::Database => "database",
            Self::S3 => "s3",
            Self::Redis => "redis",
            Self::BackupKey => "backup_key",
        }
    }

    #[must_use]
    pub const fn storage(self) -> Storage {
        match self {
            Self::Resend => Storage::Resend,
            Self::Database => Storage::Database,
            Self::S3 => Storage::S3,
            Self::Redis => Storage::Redis,
            Self::BackupKey => Storage::Backup,
        }
    }

    /// Whether the step needs the e-mail (so runs before the database step).
    #[must_use]
    pub const fn needs_targets(self) -> bool {
        matches!(self, Self::Resend)
    }
}

/// `erasure_steps.status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum StepStatus {
    Pending,
    Done,
    Failed,
    /// `anonymize_user()` would refuse the erasure (seeded administrator, no other active
    /// administrator to take the account's objects over): terminal, never retried, and no step
    /// outside the database runs for it. A new request runs the steps again once it is allowed.
    Refused,
}

/// A row of `erasure_steps`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct StepState {
    pub step: Step,
    pub status: StepStatus,
    pub attempts: i32,
    /// A short reason, never a value of the user.
    pub last_error: Option<String>,
}

/// What `anonymize_user()` did (its JSON answer). `handed_over_to`, `deleted_private_events` and
/// `revoked_sessions` are absent when the account was already anonymized. The caller that
/// requested the erasure publishes `revoked_sessions` to the revocation list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Anonymization {
    #[schema(example = 42)]
    pub user_id: i32,
    /// `true` when the account had already been anonymized: nothing was changed.
    #[schema(example = false)]
    pub already_anonymized: bool,
    /// The administrator who took over the account's groups, projects and non-private events.
    #[serde(default)]
    #[schema(example = 1, nullable)]
    pub handed_over_to: Option<i32>,
    /// Private events of the account, deleted.
    #[serde(default)]
    #[schema(example = 3, nullable)]
    pub deleted_private_events: Option<i64>,
    /// Sessions of the account, closed (ids, never a token).
    #[serde(default)]
    #[schema(example = json!(["0b6c1d3e-7a52-4f0e-9a43-5f1c2d8e9b10"]))]
    pub revoked_sessions: Vec<String>,
}

/// Why `anonymize_user()` would refuse an erasure (`fn_erasure_refusal`), read before any step
/// runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// No such account.
    UnknownUser,
    /// The seeded administrator (id 1).
    SeededAdmin,
    /// No other active administrator can take the account's objects over.
    NoAdmin,
}

impl Refusal {
    /// The reason `fn_erasure_refusal` returns, `None` for an unexpected one.
    #[must_use]
    pub fn from_reason(reason: &str) -> Option<Self> {
        match reason {
            "unknown_user" => Some(Self::UnknownUser),
            "seeded_admin" => Some(Self::SeededAdmin),
            "no_admin" => Some(Self::NoAdmin),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnknownUser => "unknown_user",
            Self::SeededAdmin => "seeded_admin",
            Self::NoAdmin => "no_admin",
        }
    }
}

/// The store the scan and the erasure use.
// async_trait marks the boxed futures `#[must_use]` again.
#[allow(clippy::double_must_use)]
#[async_trait]
pub trait ComplianceStore: Send + Sync {
    /// `fn_compliance_scan()`.
    async fn scan(&self) -> Result<Vec<Finding>, StoreError>;
    /// Appends to `compliance_journal`.
    async fn journal(&self, entry: &JournalEntry) -> Result<(), StoreError>;
    /// Appends every entry to `compliance_journal` in one transaction: all of them or none, so a
    /// retried scan never journals the same finding twice (MAIR-420).
    async fn journal_all(&self, entries: &[JournalEntry]) -> Result<(), StoreError>;
    /// Whether the account exists (archived or anonymized ones included).
    async fn user_exists(&self, user_id: i32) -> Result<bool, StoreError>;
    /// `fn_erasure_targets(user_id)`.
    async fn erasure_targets(&self, user_id: i32) -> Result<Option<ErasureTargets>, StoreError>;
    /// Creates the missing `erasure_steps` rows of `user_id` (pending), keeps the others.
    async fn ensure_steps(&self, user_id: i32) -> Result<(), StoreError>;
    /// The steps of `user_id`.
    async fn steps(&self, user_id: i32) -> Result<Vec<StepState>, StoreError>;
    /// Records the outcome of one attempt of a step.
    async fn record_step(
        &self,
        user_id: i32,
        step: Step,
        status: StepStatus,
        error: Option<&str>,
    ) -> Result<(), StoreError>;
    /// The users whose erasure is not finished.
    async fn unfinished_erasures(&self) -> Result<Vec<i32>, StoreError>;
    /// `anonymize_user(user_id)` (MAIR-289).
    async fn anonymize(&self, user_id: i32) -> Result<Anonymization, StoreError>;
    /// `fn_erasure_refusal(user_id)`: why `anonymize_user()` would refuse, `None` when it can run.
    async fn erasure_refusal(&self, user_id: i32) -> Result<Option<Refusal>, StoreError>;
    /// `fn_archived_overdue_users()`: the accounts archived longer than the `users` retention
    /// policy, not anonymized yet.
    async fn archived_overdue_users(&self) -> Result<Vec<i32>, StoreError>;
    /// End (nanoseconds since the epoch) of the window the last stored-log scan read, from its
    /// `log_scan_window` journal entry (MAIR-1364); `None` before the first scan.
    async fn last_log_scan_end(&self) -> Result<Option<i64>, StoreError> {
        Ok(None)
    }
    /// A page of the matches the stored-log scan listed, newest first, with the total (MAIR-1364).
    async fn log_findings(
        &self,
        _limit: u32,
        _offset: u32,
    ) -> Result<(Vec<LogFinding>, i64), StoreError> {
        Ok((vec![], 0))
    }
}

/// A match of the stored-log scan, as listed in the journal for review (MAIR-1364): never the
/// value, the line is masked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct LogFinding {
    /// Journal entry id.
    #[schema(example = 128)]
    pub id: i64,
    /// Type of personal data the broad pattern looks for.
    #[schema(example = "email")]
    pub data_type: String,
    /// Where the line was written: `namespace/pod/container`.
    #[schema(example = "mairie360-dev/mairie360-api-7c9d/mairie360-api")]
    pub source: String,
    /// Date of the log line (RFC 3339, nanoseconds), absent when the entry carries none.
    #[schema(example = "2026-12-18T10:00:00.123456789Z", nullable)]
    pub log_time: Option<String>,
    /// When the scan listed it.
    #[schema(example = "2026-12-18T12:00:03.4Z")]
    pub detected_at: String,
    /// The line with the personal data replaced and cut short: never the value.
    #[schema(example = "created <email>", nullable)]
    pub masked_line: Option<String>,
}

/// A store failure, described without the data (the lib's errors are already value-free).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreError(pub String);

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}
