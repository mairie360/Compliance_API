//! `GET /api/v1/log-findings` (MAIR-1364): the matches of the stored-log scan, for a human to
//! review. Read-only, service secret only. Nothing is erased or changed by listing them.

use crate::auth::ServiceCaller;
use crate::endpoints::pagination::PageParams;
use crate::store::pg::PgStore;
use crate::store::{ComplianceStore, LogFinding};
use actix_web::{get, web, HttpResponse};
use mairie360_api_lib::state::AppState;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// A page of the stored-log findings.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct LogFindingsPage {
    pub items: Vec<LogFinding>,
    /// Number of findings listed in the journal.
    #[schema(example = 3)]
    pub total: i64,
    #[schema(example = 100)]
    pub limit: u32,
    #[schema(example = 0)]
    pub offset: u32,
}

#[utoipa::path(
    get,
    path = "/log-findings",
    summary = "Personal data found in the stored logs",
    description = "What the scan of the stored logs listed in the compliance journal, newest first: \
                   the type of data (a broad pattern matched, so false positives are expected), where \
                   the line was written, its date and the line with the data replaced. Never the \
                   value; nothing is erased or changed in the logs, a human reviews the list. Empty \
                   while the log store is not configured on the instance (`COCKPIT_LOGS_URL`). \
                   Service secret (`X-Internal-Token`) only.",
    params(PageParams),
    responses(
        (status = 200, description = "A page of findings, newest first.", body = LogFindingsPage, example = json!({
            "items": [{
                "id": 128, "data_type": "email",
                "source": "mairie360-dev/mairie360-api-7c9d/mairie360-api",
                "log_time": "2026-12-18T10:00:00.123456789Z",
                "detected_at": "2026-12-18 12:00:03.4+00",
                "masked_line": "created <email>"
            }],
            "total": 1, "limit": 100, "offset": 0
        })),
        (status = 401, description = "Missing or wrong `X-Internal-Token` service secret (a JWT is never accepted).", body = String, content_type = "text/plain", example = json!("Missing or invalid service token.")),
        (status = 500, description = "The journal could not be read.", body = String, content_type = "text/plain")
    ),
    tag = "Compliance"
)]
#[get("/log-findings")]
pub async fn list_log_findings(
    _caller: ServiceCaller,
    state: web::Data<AppState>,
    query: web::Query<PageParams>,
) -> HttpResponse {
    let page = query.page();
    let store = PgStore::new(state.get_smart_db().clone());
    match store.log_findings(page.limit, page.offset).await {
        Ok((items, total)) => HttpResponse::Ok().json(LogFindingsPage {
            items,
            total,
            limit: page.limit,
            offset: page.offset,
        }),
        Err(error) => {
            tracing::error!(error = %error, "stored log findings could not be read");
            HttpResponse::InternalServerError().body("The findings could not be read.")
        }
    }
}
