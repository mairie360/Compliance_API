//! The erasure of a user has no Keycloak step any more: `ensure_steps` creates the five steps of
//! Resend, the database, S3, Redis and the backup key, whatever the Database release (the `keycloak`
//! step is refused by v4.0.0 and ignored here before it). Runs as `compliance_api`, like in staging.

use compliance_api::store::pg::PgStore;
use compliance_api::store::{ComplianceStore, Refusal, Step, StepStatus};
use mairie360_api_lib::state::AppState;
use mairie360_api_lib::test_setup::queries_setup::{get_shared_db_as, ADMIN_ID};
use serial_test::serial;

const API_ROLE: &str = "compliance_api";
/// Nothing listens on port 1: these queries declare no cache key, so Redis is never used.
const UNREACHABLE_REDIS: &str = "redis://127.0.0.1:1";

#[actix_web::test]
#[serial]
async fn the_steps_of_an_erasure_do_not_include_keycloak() {
    let state = AppState::new(
        UNREACHABLE_REDIS.to_owned(),
        get_shared_db_as(API_ROLE).await,
    )
    .await;
    let store = PgStore::new(state.get_smart_db().clone());
    let user_id = *ADMIN_ID.get().unwrap();

    store.ensure_steps(user_id).await.expect("create the steps");
    let steps = store.steps(user_id).await.expect("read the steps");

    let mut names: Vec<&str> = steps.iter().map(|s| s.step.as_str()).collect();
    names.sort_unstable();
    assert_eq!(
        names,
        ["backup_key", "database", "redis", "resend", "s3"],
        "{steps:?}"
    );
    assert!(Step::ORDER.iter().all(|s| s.as_str() != "keycloak"));
}

/// The pre-check reads `fn_erasure_refusal` and the scheduled erasure `fn_archived_overdue_users`
/// as `compliance_api`; a `refused` erasure is not retried.
#[actix_web::test]
#[serial]
async fn mair_1314_refusal_overdue_accounts_and_refused_steps_as_the_api_role() {
    let state = AppState::new(
        UNREACHABLE_REDIS.to_owned(),
        get_shared_db_as(API_ROLE).await,
    )
    .await;
    let store = PgStore::new(state.get_smart_db().clone());

    assert_eq!(
        store.erasure_refusal(i32::MAX).await.expect("pre-check"),
        Some(Refusal::UnknownUser)
    );
    assert_eq!(
        store.erasure_refusal(1).await.expect("pre-check"),
        Some(Refusal::SeededAdmin)
    );
    store
        .archived_overdue_users()
        .await
        .expect("list the accounts archived past their retention");

    let user_id = *ADMIN_ID.get().unwrap();
    store.ensure_steps(user_id).await.expect("create the steps");
    for step in Step::ORDER {
        store
            .record_step(user_id, step, StepStatus::Refused, Some("no_admin"))
            .await
            .expect("record a refused step");
    }
    assert!(
        !store
            .unfinished_erasures()
            .await
            .expect("list the unfinished erasures")
            .contains(&user_id),
        "a refused erasure is not retried"
    );
}

/// The actions of the scan run as `compliance_api`: the purge of what is left on anonymized
/// accounts and the retention run.
#[actix_web::test]
#[serial]
async fn mair_1315_purge_and_retention_run_as_the_api_role() {
    let state = AppState::new(
        UNREACHABLE_REDIS.to_owned(),
        get_shared_db_as(API_ROLE).await,
    )
    .await;
    let store = PgStore::new(state.get_smart_db().clone());
    store
        .purge_erased_user_data()
        .await
        .expect("purge the data left on anonymized accounts");
    let applied = store
        .apply_retention_policies()
        .await
        .expect("apply the retention policies");
    assert!(
        applied.iter().any(|p| p.location == "sessions"),
        "{applied:?}"
    );
}
