//! `POST /api/v1/scans` (MAIR-498): runs the database scan now (service secret only).

use crate::auth::ServiceCaller;
use crate::erasure::connectors::Connectors;
use crate::scan::scan_and_act;
use crate::store::pg::PgStore;
use crate::store::Finding;
use actix_web::{post, web, HttpResponse};
use mairie360_api_lib::state::AppState;
#[utoipa::path(
    post,
    path = "/scans",
    summary = "Run the compliance scans now",
    description = "Runs the deterministic scan of the instance's database (rows past their retention, \
                   accounts archived longer than the `users` policy, data left on anonymized accounts; \
                   the free text of the messages is out of scope) and, when configured, of the Redis keys \
                   without TTL or with a TTL above `REDIS_LONG_TTL_SECONDS` (by prefix), writes each \
                   finding to the compliance journal and returns them: counts and locations, never a \
                   value. Each kind of finding is then acted on, journaled as proof: \
                   `retention_overdue` applies the retention policies now, `erased_user_data` \
                   removes what is left on the anonymized accounts, `archived_overdue` starts the \
                   erasure of those accounts (same steps as `POST /erasures/{userId}`). An action \
                   that fails is journaled and does not fail the scan. The findings returned are \
                   the ones found before the actions. Service secret (`X-Internal-Token`) only.",
    responses(
        (status = 200, description = "Findings of the scan (possibly empty).", body = [Finding]),
        (status = 401, description = "Missing or wrong `X-Internal-Token` service secret (a JWT is never accepted).", body = String, content_type = "text/plain", example = json!("Missing or invalid service token.")),
        (status = 500, description = "The scan could not run.", body = String, content_type = "text/plain")
    ),
    tag = "Compliance"
)]
#[post("/scans")]
pub async fn run_scan(
    _caller: ServiceCaller,
    state: web::Data<AppState>,
    connectors: web::Data<Connectors>,
) -> HttpResponse {
    let store = PgStore::new(state.get_smart_db().clone());
    match scan_and_act(&store, &connectors).await {
        Ok(findings) => HttpResponse::Ok().json(findings),
        Err(error) => {
            tracing::error!(error = %error, "database compliance scan failed");
            HttpResponse::InternalServerError().body("The scan could not run.")
        }
    }
}
