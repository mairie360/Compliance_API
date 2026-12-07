//! What the service does with the findings of a database scan: each kind of finding has its
//! action, journaled as proof without the data.
//!
//! - `retention_overdue`: applies the retention policies now (`fn_apply_retention_policies`);
//! - `erased_user_data`: removes what is left on the anonymized accounts
//!   (`fn_purge_erased_user_data`);
//! - `archived_overdue`: erases the accounts archived longer than the `users` policy through the
//!   steps of an administrator's erasure (Resend, database, S3, Redis, backup key).
//!
//! An action that fails is journaled `failed` with a value-free reason and does not stop the
//! others; the next scan finds the rows again.

use crate::erasure::connectors::Connectors;
use crate::erasure::erase_archived_overdue;
use crate::store::{Action, ComplianceStore, Finding, JournalEntry, Purged, Storage, StoreError};

pub const RETENTION_OVERDUE: &str = "retention_overdue";
pub const ERASED_USER_DATA: &str = "erased_user_data";
pub const ARCHIVED_OVERDUE: &str = "archived_overdue";

/// What the actions of one scan did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ActionsRun {
    /// Rows removed by the retention policies.
    pub retention_rows: i64,
    /// Rows removed from the anonymized accounts.
    pub purged_rows: i64,
    /// Archived accounts whose erasure was started.
    pub erasures_started: usize,
    /// Actions that failed (journaled).
    pub failures: usize,
}

fn has(findings: &[Finding], kind: &str) -> bool {
    findings.iter().any(|f| f.kind == kind && f.rows > 0)
}

fn removed(kind: &str, purged: &Purged) -> JournalEntry {
    JournalEntry {
        kind: kind.into(),
        storage: Storage::Database,
        location: purged.location.clone(),
        action: Action::Erased,
        rows: purged.rows,
        masked_excerpt: None,
        cause_hint: None,
        user_id: None,
    }
}

fn failed(kind: &str, location: &str, error: &StoreError) -> JournalEntry {
    JournalEntry {
        kind: kind.into(),
        storage: Storage::Database,
        location: location.into(),
        action: Action::Failed,
        rows: None,
        masked_excerpt: None,
        cause_hint: Some(error.0.chars().take(255).collect()),
        user_id: None,
    }
}

/// Journals the rows a purge removed (the tables with nothing removed are left out) and returns
/// their count.
async fn journal_purge(
    store: &dyn ComplianceStore,
    kind: &str,
    purged: &[Purged],
) -> Result<i64, StoreError> {
    let entries: Vec<JournalEntry> = purged
        .iter()
        .filter(|p| p.rows.unwrap_or(0) > 0)
        .map(|p| removed(kind, p))
        .collect();
    store.journal_all(&entries).await?;
    Ok(entries.iter().filter_map(|e| e.rows).sum())
}

/// Runs the action of every kind of finding the scan reported.
///
/// # Errors
///
/// Only when a failure cannot be journaled; a failing action is journaled and counted instead.
pub async fn act_on_findings(
    store: &dyn ComplianceStore,
    connectors: &Connectors,
    findings: &[Finding],
) -> Result<ActionsRun, StoreError> {
    let mut run = ActionsRun::default();
    if has(findings, RETENTION_OVERDUE) {
        match store.apply_retention_policies().await {
            Ok(purged) => {
                run.retention_rows = journal_purge(store, "retention_applied", &purged).await?;
            }
            Err(error) => {
                tracing::error!(error = %error, "retention policies could not be applied");
                store
                    .journal(&failed("retention_applied", "retention_policies", &error))
                    .await?;
                run.failures += 1;
            }
        }
    }
    if has(findings, ERASED_USER_DATA) {
        match store.purge_erased_user_data().await {
            Ok(purged) => {
                run.purged_rows = journal_purge(store, "erased_user_data_purged", &purged).await?;
            }
            Err(error) => {
                tracing::error!(error = %error, "data left on anonymized accounts could not be purged");
                store
                    .journal(&failed("erased_user_data_purged", "users", &error))
                    .await?;
                run.failures += 1;
            }
        }
    }
    if has(findings, ARCHIVED_OVERDUE) {
        match erase_archived_overdue(store, connectors).await {
            Ok(started) => run.erasures_started = started,
            Err(error) => {
                tracing::error!(error = %error, "archived accounts could not be listed");
                store
                    .journal(&failed("archived_overdue_erasure", "users", &error))
                    .await?;
                run.failures += 1;
            }
        }
    }
    tracing::info!(
        retention_rows = run.retention_rows,
        purged_rows = run.purged_rows,
        erasures_started = run.erasures_started,
        failures = run.failures,
        "compliance scan actions done"
    );
    Ok(run)
}

#[cfg(test)]
mod tests {
    use super::{
        act_on_findings, ActionsRun, ARCHIVED_OVERDUE, ERASED_USER_DATA, RETENTION_OVERDUE,
    };
    use crate::erasure::connectors::Connectors;
    use crate::scan::tests::FakeStore;
    use crate::store::{Action, Finding, Purged};

    fn finding(kind: &str, location: &str, rows: i64) -> Finding {
        Finding {
            kind: kind.into(),
            location: location.into(),
            rows,
            detail: "past its period".into(),
        }
    }

    fn purged(location: &str, rows: Option<i64>) -> Purged {
        Purged {
            location: location.into(),
            rows,
        }
    }

    #[actix_web::test]
    async fn mair_1315_no_finding_no_action() {
        let store = FakeStore::default();
        let run = act_on_findings(&store, &Connectors::from_env(), &[])
            .await
            .unwrap();
        assert_eq!(run, ActionsRun::default());
        assert!(store.calls.lock().unwrap().is_empty());
        assert!(store.journal.lock().unwrap().is_empty());
    }

    #[actix_web::test]
    async fn mair_1315_each_kind_of_finding_runs_its_action_and_is_journaled() {
        let store = FakeStore {
            retention: vec![
                purged("sessions", Some(4)),
                purged("connection_logs", Some(0)),
                purged("users_audit_log", None),
            ],
            purged: vec![
                purged("user_preferences", Some(2)),
                purged("users", Some(1)),
            ],
            archived: vec![7],
            ..FakeStore::default()
        };
        let findings = [
            finding(RETENTION_OVERDUE, "sessions", 4),
            finding(ERASED_USER_DATA, "user_preferences.user_id", 2),
            finding(ARCHIVED_OVERDUE, "users", 1),
        ];
        let run = act_on_findings(&store, &Connectors::from_env(), &findings)
            .await
            .unwrap();
        assert_eq!(
            run,
            ActionsRun {
                retention_rows: 4,
                purged_rows: 3,
                erasures_started: 1,
                failures: 0,
            }
        );
        assert_eq!(
            *store.calls.lock().unwrap(),
            vec!["retention", "purge", "archived"]
        );
        let journal = store.journal.lock().unwrap();
        let removed: Vec<(&str, &str, Option<i64>)> = journal
            .iter()
            .filter(|e| e.action == Action::Erased)
            .map(|e| (e.kind.as_str(), e.location.as_str(), e.rows))
            .collect();
        // Only the tables with rows removed are journaled, never a value.
        assert_eq!(
            removed,
            vec![
                ("retention_applied", "sessions", Some(4)),
                ("erased_user_data_purged", "user_preferences", Some(2)),
                ("erased_user_data_purged", "users", Some(1)),
            ]
        );
        assert!(journal.iter().all(|e| e.masked_excerpt.is_none()));
    }

    #[actix_web::test]
    async fn mair_1315_a_finding_without_rows_runs_nothing() {
        let store = FakeStore::default();
        let findings = [finding(ERASED_USER_DATA, "users", 0)];
        act_on_findings(&store, &Connectors::from_env(), &findings)
            .await
            .unwrap();
        assert!(store.calls.lock().unwrap().is_empty());
    }

    #[actix_web::test]
    async fn mair_1315_a_failing_action_is_journaled_and_does_not_stop_the_others() {
        let store = FakeStore {
            fail_actions: true,
            archived: vec![],
            ..FakeStore::default()
        };
        let findings = [
            finding(RETENTION_OVERDUE, "sessions", 4),
            finding(ERASED_USER_DATA, "users", 1),
            finding(ARCHIVED_OVERDUE, "users", 1),
        ];
        let run = act_on_findings(&store, &Connectors::from_env(), &findings)
            .await
            .unwrap();
        assert_eq!(run.failures, 2);
        assert_eq!(
            *store.calls.lock().unwrap(),
            vec!["retention", "purge", "archived"]
        );
        let journal = store.journal.lock().unwrap();
        let failed: Vec<&str> = journal
            .iter()
            .filter(|e| e.action == Action::Failed)
            .map(|e| e.kind.as_str())
            .collect();
        assert_eq!(failed, vec!["retention_applied", "erased_user_data_purged"]);
    }
}
