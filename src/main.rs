// An id read as `u64` and cast with `as i32` silently wraps (`2^32 + 1` becomes `1`, another row):
// convert with `mairie360_api_lib::database::db_interface::id_to_sql` / `id_from_sql` or
// `i32::try_from` instead (MAIR-422). Keep these lints on in every API generated from the template.
#![deny(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss
)]

use actix_web::middleware::from_fn;
use actix_web::{middleware, web, App, HttpServer};

use compliance_api::auth::ServiceToken;
use compliance_api::database::pg_url::build_pg_url;
use compliance_api::endpoints::health::wait_for_postgres;
use compliance_api::endpoints::swagger::{api_docs_enabled, ApiDoc, API_DOCS_ENABLED};
use compliance_api::endpoints::{config, health};
use compliance_api::erasure::connectors::Connectors;
use compliance_api::erasure::{retry_unfinished, DEFAULT_RETRY_SECONDS};
use compliance_api::scan::{scan_and_act, scan_interval};
use compliance_api::store::pg::PgStore;

use mairie360_api_lib::env_manager::{get_critical_env_var, get_env_var};
use mairie360_api_lib::logging::telemetry::{init_telemetry, TracingLogger};
use mairie360_api_lib::request_log::{
    hide_query, request_logger, restore_query, RedactedRootSpanBuilder,
};
use mairie360_api_lib::state::AppState;

use utoipa::OpenApi;
use utoipa_swagger_ui::SwaggerUi;

/// Postgres gets this many tries at startup, [`STARTUP_DB_RETRY_DELAY`] apart (about 30 s in all with
/// the 2 s timeout of each try), before the API gives up.
const STARTUP_DB_ATTEMPTS: u32 = 10;
const STARTUP_DB_RETRY_DELAY: std::time::Duration = std::time::Duration::from_secs(1);

//                                        -- MAIN FUNCTION --

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    // Logs on stdout in the format shared by every API (`RUST_LOG`, default `info`;
    // `LOG_FORMAT=json` for JSON lines), plus the trace export when `OTEL_EXPORTER_OTLP_ENDPOINT`
    // is set (MAIR-503); flushed on drop.
    let _telemetry = init_telemetry("compliance-api");
    // Secret the services of the instance send in `X-Internal-Token` (`COMPLIANCE_API_TOKEN`, at
    // least 32 characters). Without it nothing under `/api` could be called safely: refuse to start.
    let service_token = web::Data::new(ServiceToken::from_env(get_env_var).map_err(|e| {
        tracing::error!("service token: {e}");
        std::io::Error::other(e)
    })?);
    let redis_url = get_critical_env_var("REDIS_URL");
    let db_user = get_critical_env_var("DB_USER");
    let db_password = get_critical_env_var("DB_PASSWORD");
    let db_host = get_critical_env_var("DB_HOST");
    let db_port = get_critical_env_var("DB_PORT");
    let db_name = get_critical_env_var("DB_NAME");
    let pg_url = build_pg_url(&db_user, &db_password, &db_host, &db_port, &db_name);
    let state = AppState::new(redis_url, pg_url).await;
    // The lib keeps going without a pool when Postgres is unreachable: refuse to start instead, so
    // the pod restarts (with backoff) rather than staying up and answering 500 to every request.
    if !wait_for_postgres(&state, STARTUP_DB_ATTEMPTS, STARTUP_DB_RETRY_DELAY).await {
        tracing::error!("Postgres did not answer at startup, exiting");
        return Err(std::io::Error::other("Postgres unreachable at startup"));
    }
    // Erasure connectors (MAIR-498) and the background retry of the unfinished erasures, every
    // ERASURE_RETRY_SECONDS (5 min by default).
    let connectors = web::Data::new(Connectors::from_env());
    // Permanent scan (MAIR-498): every SCAN_INTERVAL_SECONDS (6 h by default, 0 disables it), each
    // finding followed by its action (`scan::actions`).
    if let Some(interval) = scan_interval(get_env_var("SCAN_INTERVAL_SECONDS").as_deref()) {
        let store = PgStore::new(state.get_smart_db().clone());
        let connectors = connectors.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            loop {
                ticker.tick().await;
                if let Err(error) = scan_and_act(&store, &connectors).await {
                    tracing::error!(error = %error, "scheduled compliance scan failed");
                }
            }
        });
    }
    {
        let store = PgStore::new(state.get_smart_db().clone());
        let connectors = connectors.clone();
        let seconds = get_env_var("ERASURE_RETRY_SECONDS")
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(DEFAULT_RETRY_SECONDS)
            .max(10);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(std::time::Duration::from_secs(seconds));
            loop {
                ticker.tick().await;
                if let Err(error) = retry_unfinished(&store, &connectors).await {
                    tracing::error!(error = %error, "erasure retry failed");
                }
            }
        });
    }
    let data = web::Data::new(state);
    let host = get_critical_env_var("HOST");
    let port = get_critical_env_var("PORT");
    let bind_address = format!("{}:{}", host, port);
    let docs_enabled = api_docs_enabled(get_env_var(API_DOCS_ENABLED).as_deref());
    tracing::info!(docs_enabled, "Swagger UI and OpenAPI document served");

    let server = HttpServer::new(move || {
        App::new()
            .app_data(data.clone())
            .app_data(connectors.clone())
            .app_data(service_token.clone())
            // Method and path only, never the query string: a caller may put a value there by
            // mistake (see `request_log` of mairie360_api_lib).
            .wrap(request_logger())
            // One span per request (MAIR-503), including those refused by the service-token gate;
            // it continues the `traceparent` of the caller. The query string is hidden from the
            // span and given back to the handlers.
            .wrap(from_fn(restore_query))
            .wrap(TracingLogger::<RedactedRootSpanBuilder>::new())
            .wrap(from_fn(hide_query))
            // Every response is JSON or plain text: forbid browsers from sniffing it as HTML.
            .wrap(middleware::DefaultHeaders::new().add(("X-Content-Type-Options", "nosniff")))
            // 1. Swagger UI and the OpenAPI document (public), only where explicitly enabled:
            //    dev and test stacks, never the production deployment.
            .configure(|cfg| {
                if docs_enabled {
                    cfg.service(
                        SwaggerUi::new("/swagger-ui/{_:.*}")
                            .url("/api-docs/openapi.json", ApiDoc::openapi()),
                    );
                }
            })
            // 2. Public probes
            .service(health::health)
            .service(health::ready)
            // 3. Endpoints for the other services of the instance: every handler takes a
            //    `ServiceCaller` (`X-Internal-Token` secret, `auth.rs`); no agent calls this service.
            .service(web::scope("/api").configure(config))
    })
    .bind(bind_address)?;

    let addr = server.addrs().first().copied();
    tokio::spawn(async move {
        if let Some(addr) = addr {
            tracing::info!("Server listening on http://{addr}");
        }
    });

    server.run().await
}
