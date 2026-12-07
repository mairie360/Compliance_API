//! Centralized erasure of a user (MAIR-498): the compliance service is the only one holding the
//! admin rights of Resend and the erasure rights on S3 and Redis. An erasure is a set
//! of steps (`erasure_steps`), each idempotent, journaled as proof (`compliance_journal`, without
//! the data) and retried until done:
//!
//! 1. Resend, which needs the e-mail (`fn_erasure_targets`);
//! 2. the database (`anonymize_user`, MAIR-289), once those are done since it clears them;
//! 3. S3, Redis and the backup key (MAIR-500), keyed by the user id.
//!
//! Before any step, `fn_erasure_refusal` tells whether `anonymize_user()` would refuse (seeded
//! administrator, no other active administrator): the steps are then recorded `refused`, never
//! retried, so that the Resend contact of an account that stays is never deleted.

pub mod connectors;

use crate::store::{
    Action, Anonymization, ComplianceStore, JournalEntry, Refusal, Step, StepState, StepStatus,
    StoreError,
};
use connectors::{Connector, Connectors, ErasureContext, Outcome};
use std::collections::HashMap;

/// Default period of the retry of the unfinished erasures.
pub const DEFAULT_RETRY_SECONDS: u64 = 300;

fn connector(connectors: &Connectors, step: Step) -> Option<&dyn Connector> {
    match step {
        Step::Resend => Some(connectors.resend.as_ref()),
        Step::S3 => Some(connectors.s3.as_ref()),
        Step::Redis => Some(connectors.redis.as_ref()),
        Step::BackupKey => Some(connectors.backup_key.as_ref()),
        Step::Database => None,
    }
}

fn entry(user_id: i32, step: Step, action: Action, hint: Option<&str>) -> JournalEntry {
    JournalEntry {
        kind: if hint == Some(NOT_CONFIGURED) {
            "erasure_skipped".into()
        } else {
            "erasure_step".into()
        },
        storage: step.storage(),
        location: step.as_str().into(),
        action,
        rows: None,
        masked_excerpt: None,
        cause_hint: hint.map(str::to_owned),
        user_id: Some(user_id),
    }
}

const NOT_CONFIGURED: &str = "not configured on this instance";

/// What one run of the erasure of a user did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ErasureRun {
    /// `anonymize_user()` would refuse: nothing ran, the unfinished steps are recorded `refused`.
    Refused(Refusal),
    /// The steps ran (or resumed). `anonymization` is the answer of `anonymize_user()` when the
    /// database step ran in this run, `None` when it was already done or still waits for Resend.
    Ran {
        steps: Vec<StepState>,
        anonymization: Option<Anonymization>,
    },
}

/// Records the unfinished steps of `user_id` as refused, and journals the refusal once.
async fn refuse(
    store: &dyn ComplianceStore,
    user_id: i32,
    refusal: Refusal,
) -> Result<(), StoreError> {
    let steps = store.steps(user_id).await?;
    let open: Vec<Step> = steps
        .iter()
        .filter(|s| !matches!(s.status, StepStatus::Done | StepStatus::Refused))
        .map(|s| s.step)
        .collect();
    for step in &open {
        store
            .record_step(user_id, *step, StepStatus::Refused, Some(refusal.as_str()))
            .await?;
    }
    if !open.is_empty() {
        store
            .journal(&JournalEntry {
                kind: "erasure_refused".into(),
                storage: Step::Database.storage(),
                location: Step::Database.as_str().into(),
                action: Action::Failed,
                rows: None,
                masked_excerpt: None,
                cause_hint: Some(refusal.as_str().into()),
                user_id: Some(user_id),
            })
            .await?;
    }
    tracing::warn!(user_id, reason = refusal.as_str(), "erasure refused");
    Ok(())
}

/// Runs (or resumes) the erasure of `user_id`.
///
/// # Errors
///
/// A store failure; a failing step is recorded (`failed`, reason) and retried later instead.
pub async fn run_erasure(
    store: &dyn ComplianceStore,
    connectors: &Connectors,
    user_id: i32,
) -> Result<ErasureRun, StoreError> {
    if let Some(refusal) = store.erasure_refusal(user_id).await? {
        refuse(store, user_id, refusal).await?;
        return Ok(ErasureRun::Refused(refusal));
    }
    store.ensure_steps(user_id).await?;
    let mut status: HashMap<Step, StepStatus> = store
        .steps(user_id)
        .await?
        .into_iter()
        .map(|s| (s.step, s.status))
        .collect();
    let mut targets = store.erasure_targets(user_id).await?;
    let mut anonymization = None;
    for step in Step::ORDER {
        if status.get(&step) == Some(&StepStatus::Done) {
            continue;
        }
        let result = if step == Step::Database {
            let ready = Step::ORDER
                .iter()
                .filter(|s| s.needs_targets())
                .all(|s| status.get(s) == Some(&StepStatus::Done));
            if !ready {
                // Stays pending: the database step clears what the earlier steps still need.
                continue;
            }
            match store.anonymize(user_id).await {
                Ok(result) => {
                    anonymization = Some(result);
                    Ok(Outcome::Erased)
                }
                Err(e) => Err(e.0),
            }
        } else {
            let Some(connector) = connector(connectors, step) else {
                continue;
            };
            let context = ErasureContext {
                user_id,
                targets: targets.clone(),
            };
            connector.erase(&context).await
        };
        let (new_status, action, hint) = match &result {
            Ok(Outcome::Erased) => (StepStatus::Done, Action::Erased, None),
            Ok(Outcome::NotConfigured) => {
                (StepStatus::Done, Action::Detected, Some(NOT_CONFIGURED))
            }
            Err(reason) => (StepStatus::Failed, Action::Failed, Some(reason.as_str())),
        };
        store.record_step(user_id, step, new_status, hint).await?;
        store.journal(&entry(user_id, step, action, hint)).await?;
        if new_status == StepStatus::Failed {
            tracing::warn!(
                user_id,
                step = step.as_str(),
                reason = hint.unwrap_or_default(),
                "erasure step failed, retried later"
            );
        }
        if step == Step::Database && new_status == StepStatus::Done {
            // The account no longer holds them: the steps after the database run by user id only.
            targets = None;
        }
        status.insert(step, new_status);
    }
    Ok(ErasureRun::Ran {
        steps: store.steps(user_id).await?,
        anonymization,
    })
}

/// Resumes every unfinished erasure (background retry of `main.rs`).
///
/// # Errors
///
/// The store's error when the unfinished erasures cannot be listed.
pub async fn retry_unfinished(
    store: &dyn ComplianceStore,
    connectors: &Connectors,
) -> Result<usize, StoreError> {
    let users = store.unfinished_erasures().await?;
    for user_id in &users {
        if let Err(error) = run_erasure(store, connectors, *user_id).await {
            tracing::error!(user_id, error = %error, "erasure retry failed");
        }
    }
    Ok(users.len())
}

/// Erases the accounts archived longer than the `users` retention policy
/// (`fn_archived_overdue_users`), one by one, through the same steps as an administrator's
/// erasure: their Resend contact, S3 objects, Redis keys and backup key go too. Returns how many
/// were started; a failing one is logged and retried by [`retry_unfinished`].
///
/// # Errors
///
/// The store's error when the accounts cannot be listed.
pub async fn erase_archived_overdue(
    store: &dyn ComplianceStore,
    connectors: &Connectors,
) -> Result<usize, StoreError> {
    let users = store.archived_overdue_users().await?;
    for user_id in &users {
        match run_erasure(store, connectors, *user_id).await {
            Ok(_) => tracing::info!(
                user_id,
                "archived account past its retention: erasure started"
            ),
            Err(error) => {
                tracing::error!(user_id, error = %error, "erasure of an archived account failed");
            }
        }
    }
    Ok(users.len())
}

#[cfg(test)]
mod tests {
    use super::connectors::{Connector, Connectors, ErasureContext, Outcome};
    use super::{erase_archived_overdue, retry_unfinished, run_erasure, ErasureRun};
    use crate::store::{
        Action, Anonymization, ComplianceStore, ErasureTargets, Finding, JournalEntry, Purged,
        Refusal, Step, StepState, StepStatus, StoreError,
    };
    use async_trait::async_trait;
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    #[derive(Default)]
    struct MemoryStore {
        steps: Mutex<BTreeMap<(i32, String), StepState>>,
        journal: Mutex<Vec<JournalEntry>>,
        anonymized: Mutex<Vec<i32>>,
        refusal: Mutex<Option<Refusal>>,
        archived_overdue: Vec<i32>,
    }

    impl MemoryStore {
        fn steps_of(&self, user_id: i32) -> Vec<StepState> {
            self.steps
                .lock()
                .unwrap()
                .iter()
                .filter(|((u, _), _)| *u == user_id)
                .map(|(_, s)| s.clone())
                .collect()
        }
    }

    #[async_trait]
    impl ComplianceStore for MemoryStore {
        async fn scan(&self) -> Result<Vec<Finding>, StoreError> {
            Ok(vec![])
        }
        async fn journal(&self, entry: &JournalEntry) -> Result<(), StoreError> {
            self.journal.lock().unwrap().push(entry.clone());
            Ok(())
        }
        async fn journal_all(&self, entries: &[JournalEntry]) -> Result<(), StoreError> {
            self.journal.lock().unwrap().extend(entries.iter().cloned());
            Ok(())
        }
        async fn user_exists(&self, user_id: i32) -> Result<bool, StoreError> {
            Ok(user_id == 42)
        }
        async fn erasure_targets(
            &self,
            user_id: i32,
        ) -> Result<Option<ErasureTargets>, StoreError> {
            Ok(
                (!self.anonymized.lock().unwrap().contains(&user_id)).then(|| ErasureTargets {
                    email: "jane@example.com".into(),
                }),
            )
        }
        async fn ensure_steps(&self, user_id: i32) -> Result<(), StoreError> {
            let mut steps = self.steps.lock().unwrap();
            for step in Step::ORDER {
                steps
                    .entry((user_id, step.as_str().into()))
                    .or_insert(StepState {
                        step,
                        status: StepStatus::Pending,
                        attempts: 0,
                        last_error: None,
                    });
            }
            Ok(())
        }
        async fn steps(&self, user_id: i32) -> Result<Vec<StepState>, StoreError> {
            Ok(self.steps_of(user_id))
        }
        async fn record_step(
            &self,
            user_id: i32,
            step: Step,
            status: StepStatus,
            error: Option<&str>,
        ) -> Result<(), StoreError> {
            let mut steps = self.steps.lock().unwrap();
            let state = steps.get_mut(&(user_id, step.as_str().into())).unwrap();
            state.status = status;
            state.attempts += 1;
            state.last_error = error.map(str::to_owned);
            Ok(())
        }
        async fn unfinished_erasures(&self) -> Result<Vec<i32>, StoreError> {
            let mut users: Vec<i32> = self
                .steps
                .lock()
                .unwrap()
                .iter()
                .filter(|(_, s)| !matches!(s.status, StepStatus::Done | StepStatus::Refused))
                .map(|((u, _), _)| *u)
                .collect();
            users.dedup();
            Ok(users)
        }
        async fn anonymize(&self, user_id: i32) -> Result<Anonymization, StoreError> {
            let mut anonymized = self.anonymized.lock().unwrap();
            let already = anonymized.contains(&user_id);
            anonymized.push(user_id);
            Ok(Anonymization {
                user_id,
                already_anonymized: already,
                handed_over_to: (!already).then_some(1),
                deleted_private_events: (!already).then_some(0),
                revoked_sessions: if already {
                    vec![]
                } else {
                    vec!["0b6c1d3e-7a52-4f0e-9a43-5f1c2d8e9b10".into()]
                },
            })
        }
        async fn erasure_refusal(&self, _user_id: i32) -> Result<Option<Refusal>, StoreError> {
            Ok(*self.refusal.lock().unwrap())
        }
        async fn archived_overdue_users(&self) -> Result<Vec<i32>, StoreError> {
            Ok(self.archived_overdue.clone())
        }
        async fn purge_erased_user_data(&self) -> Result<Vec<Purged>, StoreError> {
            Ok(vec![])
        }
        async fn apply_retention_policies(&self) -> Result<Vec<Purged>, StoreError> {
            Ok(vec![])
        }
    }

    /// Fails the first `failures` calls, then erases; records whether it saw the targets.
    struct FakeConnector {
        failures: AtomicUsize,
        calls: Arc<AtomicUsize>,
        saw_targets: Arc<Mutex<Vec<bool>>>,
        outcome: Outcome,
    }

    impl FakeConnector {
        fn boxed(
            failures: usize,
            outcome: Outcome,
            calls: &Arc<AtomicUsize>,
            saw: &Arc<Mutex<Vec<bool>>>,
        ) -> Box<dyn Connector> {
            Box::new(Self {
                failures: AtomicUsize::new(failures),
                calls: Arc::clone(calls),
                saw_targets: Arc::clone(saw),
                outcome,
            })
        }
    }

    #[async_trait]
    impl Connector for FakeConnector {
        async fn erase(&self, context: &ErasureContext) -> Result<Outcome, String> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.saw_targets
                .lock()
                .unwrap()
                .push(context.targets.is_some());
            if self.failures.load(Ordering::SeqCst) > 0 {
                self.failures.fetch_sub(1, Ordering::SeqCst);
                return Err("service answered 503".into());
            }
            Ok(self.outcome)
        }
    }

    fn connectors(resend_failures: usize) -> (Connectors, Arc<AtomicUsize>, Arc<Mutex<Vec<bool>>>) {
        let calls = Arc::new(AtomicUsize::new(0));
        let saw = Arc::new(Mutex::new(vec![]));
        let connectors = Connectors {
            resend: FakeConnector::boxed(resend_failures, Outcome::Erased, &calls, &saw),
            s3: FakeConnector::boxed(0, Outcome::Erased, &calls, &saw),
            redis: FakeConnector::boxed(0, Outcome::Erased, &calls, &saw),
            backup_key: FakeConnector::boxed(0, Outcome::NotConfigured, &calls, &saw),
        };
        (connectors, calls, saw)
    }

    fn ran(run: ErasureRun) -> (Vec<StepState>, Option<Anonymization>) {
        match run {
            ErasureRun::Ran {
                steps,
                anonymization,
            } => (steps, anonymization),
            ErasureRun::Refused(refusal) => panic!("refused: {refusal:?}"),
        }
    }

    #[actix_web::test]
    async fn every_step_runs_once_and_is_journaled_as_proof() {
        let store = MemoryStore::default();
        let (connectors, calls, saw) = connectors(0);
        let (steps, anonymization) = ran(run_erasure(&store, &connectors, 42).await.unwrap());
        assert!(
            steps.iter().all(|s| s.status == StepStatus::Done),
            "{steps:?}"
        );
        // The answer of anonymize_user() goes back to the caller (it publishes the sessions).
        let anonymization = anonymization.expect("the database step ran in this run");
        assert!(!anonymization.already_anonymized);
        assert_eq!(anonymization.revoked_sessions.len(), 1);
        // Resend saw the targets, S3 / Redis / backup key ran after the anonymization.
        assert_eq!(*saw.lock().unwrap(), vec![true, false, false, false]);
        let journal = store.journal.lock().unwrap().clone();
        assert_eq!(journal.len(), 5);
        assert!(journal
            .iter()
            .all(|e| e.user_id == Some(42) && e.masked_excerpt.is_none()));
        assert_eq!(
            journal
                .iter()
                .filter(|e| e.kind == "erasure_skipped")
                .count(),
            1,
            "the backup key is not configured yet"
        );
        // A second run does nothing: every step is done.
        let (_, again) = ran(run_erasure(&store, &connectors, 42).await.unwrap());
        assert_eq!(again, None, "the database step does not run twice");
        assert_eq!(calls.load(Ordering::SeqCst), 4);
    }

    #[actix_web::test]
    async fn a_failing_step_blocks_the_database_until_a_retry_succeeds() {
        let store = MemoryStore::default();
        let (connectors, _, _) = connectors(1);
        let (steps, anonymization) = ran(run_erasure(&store, &connectors, 42).await.unwrap());
        assert_eq!(anonymization, None, "nothing anonymized while Resend fails");
        let resend = steps.iter().find(|s| s.step == Step::Resend).unwrap();
        assert_eq!(resend.status, StepStatus::Failed);
        assert_eq!(resend.last_error.as_deref(), Some("service answered 503"));
        assert_eq!(
            steps
                .iter()
                .find(|s| s.step == Step::Database)
                .unwrap()
                .status,
            StepStatus::Pending
        );
        assert!(
            store.anonymized.lock().unwrap().is_empty(),
            "the database step waits for Resend"
        );
        assert!(store
            .journal
            .lock()
            .unwrap()
            .iter()
            .any(|e| e.action == Action::Failed));

        assert_eq!(retry_unfinished(&store, &connectors).await.unwrap(), 1);
        let steps = store.steps_of(42);
        assert!(
            steps.iter().all(|s| s.status == StepStatus::Done),
            "{steps:?}"
        );
        assert_eq!(*store.anonymized.lock().unwrap(), vec![42]);
        assert_eq!(
            steps
                .iter()
                .find(|s| s.step == Step::Resend)
                .unwrap()
                .attempts,
            2
        );
    }

    #[actix_web::test]
    async fn mair_1314_a_refused_erasure_runs_no_step_and_is_not_retried() {
        let store = MemoryStore {
            refusal: Mutex::new(Some(Refusal::NoAdmin)),
            ..MemoryStore::default()
        };
        let (connectors, calls, _) = connectors(0);
        let run = run_erasure(&store, &connectors, 42).await.unwrap();
        assert_eq!(run, ErasureRun::Refused(Refusal::NoAdmin));
        assert_eq!(calls.load(Ordering::SeqCst), 0, "the Resend contact stays");
        assert!(store.anonymized.lock().unwrap().is_empty());
        assert!(
            store.steps_of(42).is_empty(),
            "no step for a first refused request"
        );
        assert_eq!(retry_unfinished(&store, &connectors).await.unwrap(), 0);
    }

    #[actix_web::test]
    async fn mair_1314_an_erasure_refused_while_waiting_stops_for_good_then_resumes_on_request() {
        // Resend fails first: the erasure waits for a retry.
        let store = MemoryStore::default();
        let (connectors, calls, _) = connectors(1);
        ran(run_erasure(&store, &connectors, 42).await.unwrap());
        // The last other administrator is archived meanwhile: the retry refuses for good.
        *store.refusal.lock().unwrap() = Some(Refusal::NoAdmin);
        assert_eq!(retry_unfinished(&store, &connectors).await.unwrap(), 1);
        // The steps keyed by the user id already ran; the unfinished ones are refused.
        for state in store.steps_of(42) {
            let expected = if matches!(state.step, Step::Resend | Step::Database) {
                StepStatus::Refused
            } else {
                StepStatus::Done
            };
            assert_eq!(state.status, expected, "{state:?}");
        }
        // First run: Resend (failed), S3, Redis, backup key; nothing since.
        assert_eq!(
            calls.load(Ordering::SeqCst),
            4,
            "Resend was not called again"
        );
        assert_eq!(
            store
                .journal
                .lock()
                .unwrap()
                .iter()
                .filter(|e| e.kind == "erasure_refused")
                .count(),
            1
        );
        assert_eq!(
            retry_unfinished(&store, &connectors).await.unwrap(),
            0,
            "a refused erasure is never retried"
        );
        // An administrator is back: a new request runs every step.
        *store.refusal.lock().unwrap() = None;
        let (steps, anonymization) = ran(run_erasure(&store, &connectors, 42).await.unwrap());
        assert!(
            steps.iter().all(|s| s.status == StepStatus::Done),
            "{steps:?}"
        );
        assert!(anonymization.is_some());
    }

    #[actix_web::test]
    async fn mair_1314_archived_accounts_past_their_retention_are_erased_through_every_step() {
        let store = MemoryStore {
            archived_overdue: vec![7, 9],
            ..MemoryStore::default()
        };
        let (connectors, calls, saw) = connectors(0);
        assert_eq!(
            erase_archived_overdue(&store, &connectors).await.unwrap(),
            2
        );
        assert_eq!(*store.anonymized.lock().unwrap(), vec![7, 9]);
        for user_id in [7, 9] {
            assert!(store
                .steps_of(user_id)
                .iter()
                .all(|s| s.status == StepStatus::Done));
        }
        // Resend ran with the e-mail, before the anonymization, for each account.
        assert_eq!(calls.load(Ordering::SeqCst), 8);
        assert_eq!(saw.lock().unwrap().iter().filter(|s| **s).count(), 2);
    }
}
