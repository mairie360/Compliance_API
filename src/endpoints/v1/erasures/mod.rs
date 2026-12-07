//! `POST` / `GET /api/v1/erasures/{userId}` (MAIR-498): requests (or resumes) and reads the
//! erasure of a user. Service secret only: the business API calls it when an administrator
//! erases an account, after its own pre-check, and publishes the revoked sessions it answers.

use crate::auth::ServiceCaller;
use crate::erasure::connectors::Connectors;
use crate::erasure::{run_erasure, ErasureRun};
use crate::store::pg::PgStore;
use crate::store::{Anonymization, ComplianceStore, Refusal, StepState};
use actix_web::{get, post, web, HttpResponse};
use mairie360_api_lib::state::AppState;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// What a request of erasure did.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ErasureResponse {
    /// The steps of the erasure and their status.
    pub steps: Vec<StepState>,
    /// The answer of `anonymize_user()` when the database step ran during this request: the
    /// caller publishes `revoked_sessions` to the revocation list. Absent when the database step
    /// was already done or still waits for an earlier step.
    #[schema(nullable)]
    pub anonymization: Option<Anonymization>,
}

/// Why an erasure is refused, for the caller (never a value of the user).
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ErasureRefused {
    /// `seeded_admin` or `no_admin`.
    #[schema(example = "no_admin")]
    pub reason: String,
}

fn store(state: &AppState) -> PgStore {
    PgStore::new(state.get_smart_db().clone())
}

#[utoipa::path(
    post,
    path = "/erasures/{userId}",
    summary = "Erase a user everywhere",
    description = "Starts (or resumes) the erasure of the user: Resend contact \
                   (with the e-mail read first), then the database \
                   (`anonymize_user`), then the S3 objects, the Redis keys and the backup key \
                   (MAIR-500). Each step is idempotent, recorded in `erasure_steps`, journaled as \
                   proof without the data, and retried in the background until done. A service \
                   that is not configured on the instance is recorded as such. When \
                   `anonymize_user()` would refuse (seeded administrator, no other active \
                   administrator to take the account's objects over), no step runs and the \
                   answer is 409. Service secret (`X-Internal-Token`) only.",
    params(("userId" = i32, Path, description = "Id of the account to erase.")),
    responses(
        (status = 202, description = "Erasure started or resumed: the steps, their status and what `anonymize_user()` did.", body = ErasureResponse, example = json!({
            "steps": [
                {"step": "resend", "status": "done", "attempts": 1, "last_error": null},
                {"step": "database", "status": "done", "attempts": 1, "last_error": null},
                {"step": "s3", "status": "done", "attempts": 1, "last_error": null},
                {"step": "redis", "status": "done", "attempts": 1, "last_error": null},
                {"step": "backup_key", "status": "done", "attempts": 1, "last_error": "not configured on this instance"}
            ],
            "anonymization": {
                "user_id": 42, "already_anonymized": false, "handed_over_to": 1,
                "deleted_private_events": 3, "revoked_sessions": ["0b6c1d3e-7a52-4f0e-9a43-5f1c2d8e9b10"]
            }
        })),
        (status = 401, description = "Missing or wrong `X-Internal-Token` service secret (a JWT is never accepted).", body = String, content_type = "text/plain", example = json!("Missing or invalid service token.")),
        (status = 404, description = "No such account.", body = String, content_type = "text/plain"),
        (status = 409, description = "The erasure is refused: nothing was erased.", body = ErasureRefused, example = json!({"reason": "no_admin"})),
        (status = 500, description = "The erasure could not be recorded.", body = String, content_type = "text/plain")
    ),
    tag = "Compliance"
)]
#[post("/erasures/{userId}")]
pub async fn start_erasure(
    caller: ServiceCaller,
    state: web::Data<AppState>,
    connectors: web::Data<Connectors>,
    path: web::Path<i32>,
) -> HttpResponse {
    let user_id = path.into_inner();
    let store = store(&state);
    match store.user_exists(user_id).await {
        Ok(true) => {}
        Ok(false) => return HttpResponse::NotFound().body("No such account."),
        Err(error) => {
            tracing::error!(error = %error, "erasure: cannot check the account");
            return HttpResponse::InternalServerError().body("The erasure could not be recorded.");
        }
    }
    tracing::info!(user_id, caller = %caller.0, "erasure requested");
    match run_erasure(&store, &connectors, user_id).await {
        Ok(ErasureRun::Ran {
            steps,
            anonymization,
        }) => HttpResponse::Accepted().json(ErasureResponse {
            steps,
            anonymization,
        }),
        Ok(ErasureRun::Refused(Refusal::UnknownUser)) => {
            HttpResponse::NotFound().body("No such account.")
        }
        Ok(ErasureRun::Refused(refusal)) => HttpResponse::Conflict().json(ErasureRefused {
            reason: refusal.as_str().to_owned(),
        }),
        Err(error) => {
            tracing::error!(user_id, error = %error, "erasure could not be recorded");
            HttpResponse::InternalServerError().body("The erasure could not be recorded.")
        }
    }
}

#[utoipa::path(
    get,
    path = "/erasures/{userId}",
    summary = "Read the erasure of a user",
    description = "The steps of the erasure of the user and their status (`last_error` never holds a \
                   value of the user). Service secret (`X-Internal-Token`) only.",
    params(("userId" = i32, Path, description = "Id of the account.")),
    responses(
        (status = 200, description = "The steps of the erasure.", body = [StepState]),
        (status = 401, description = "Missing or wrong `X-Internal-Token` service secret (a JWT is never accepted).", body = String, content_type = "text/plain", example = json!("Missing or invalid service token.")),
        (status = 404, description = "No erasure was requested for this account.", body = String, content_type = "text/plain"),
        (status = 500, description = "The steps could not be read.", body = String, content_type = "text/plain")
    ),
    tag = "Compliance"
)]
#[get("/erasures/{userId}")]
pub async fn read_erasure(
    _caller: ServiceCaller,
    state: web::Data<AppState>,
    path: web::Path<i32>,
) -> HttpResponse {
    match store(&state).steps(path.into_inner()).await {
        Ok(steps) if steps.is_empty() => {
            HttpResponse::NotFound().body("No erasure was requested for this account.")
        }
        Ok(steps) => HttpResponse::Ok().json(steps),
        Err(error) => {
            tracing::error!(error = %error, "erasure: cannot read the steps");
            HttpResponse::InternalServerError().body("The steps could not be read.")
        }
    }
}
