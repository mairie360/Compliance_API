//! MAIR-1241: `access-matrix.yaml` covers every operation of the `OpenAPI`, and the API answers as
//! it says. Each protected operation is called without a credential, with the valid session of an
//! agent of each role (as a bearer token, then as the service secret), and with the service secret:
//! only the last one passes, every other call gets 401 and has no effect.

use std::collections::{BTreeMap, BTreeSet};

use actix_web::test::{init_service, try_call_service, TestRequest};
use actix_web::{web, App};
use compliance_api::auth::{ServiceToken, INTERNAL_TOKEN_HEADER};
use compliance_api::endpoints::swagger::ApiDoc;
use compliance_api::endpoints::{config, health};
use compliance_api::erasure::connectors::Connectors;
use compliance_api::store::pg::PgStore;
use compliance_api::store::ComplianceStore;
use mairie360_api_lib::jwt_manager::{Claims, SESSION_JWT_AUDIENCE, SESSION_JWT_ISSUER};
use mairie360_api_lib::state::AppState;
use mairie360_api_lib::test_setup::http_setup::SeededUser;
use mairie360_api_lib::test_setup::isolated::isolated_db;
use serde::Deserialize;
use serde_json::Value;
use utoipa::OpenApi;

use crate::session_tokens::{now, set_jwt_env, sign_like_core};

const MATRIX: &str = include_str!("../../access-matrix.yaml");
const ROLES: [&str; 5] = ["Admin", "Maire", "Responsable", "User", "Guest"];
const API_ROLE: &str = "compliance_api";
const SECRET: &str = "access-matrix-test-service-secret-0123456789";
/// Nothing listens on port 1: `/ready` then answers 503, which is no access decision.
const UNREACHABLE_REDIS: &str = "redis://127.0.0.1:1";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Matrix {
    version: u32,
    api: String,
    roles: Vec<String>,
    operations: BTreeMap<String, Operation>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Operation {
    access: String,
    #[serde(default)]
    personal: Vec<String>,
    #[allow(dead_code)]
    note: Option<String>,
}

fn matrix() -> Matrix {
    yaml_serde::from_str(MATRIX).expect("access-matrix.yaml is valid")
}

/// The spec the API serves, as JSON.
fn spec() -> Value {
    serde_json::to_value(ApiDoc::openapi()).expect("serializable OpenAPI contract")
}

/// "METHOD /path" of every operation of the spec.
fn spec_operations(spec: &Value) -> BTreeSet<String> {
    let mut operations = BTreeSet::new();
    for (path, item) in spec["paths"].as_object().expect("paths") {
        for method in item.as_object().expect("operations").keys() {
            operations.insert(format!("{} {path}", method.to_uppercase()));
        }
    }
    operations
}

#[test]
fn mair_1241_the_matrix_covers_every_operation_of_the_spec() {
    let matrix = matrix();
    assert_eq!((matrix.version, matrix.api.as_str()), (1, "compliance"));
    assert_eq!(matrix.roles, ROLES);
    let spec = spec();
    let published = spec_operations(&spec);
    let listed: BTreeSet<String> = matrix.operations.keys().cloned().collect();
    let missing: Vec<_> = published.difference(&listed).collect();
    let unknown: Vec<_> = listed.difference(&published).collect();
    assert!(
        missing.is_empty(),
        "operations of the OpenAPI missing from access-matrix.yaml: {missing:?}"
    );
    assert!(
        unknown.is_empty(),
        "operations of access-matrix.yaml that the OpenAPI does not have: {unknown:?}"
    );
    for (name, op) in &matrix.operations {
        let (method, path) = name.split_once(' ').expect("METHOD /path");
        // `security: []` marks a public operation, no `security` inherits the service secret.
        let is_public = spec["paths"][path][method.to_lowercase()]["security"]
            .as_array()
            .is_some_and(Vec::is_empty);
        match op.access.as_str() {
            "public" => assert!(is_public, "{name}: the spec requires the service secret"),
            "service" => assert!(!is_public, "{name}: the spec says it is public"),
            other => panic!("{name}: unknown access {other}"),
        }
        assert!(
            op.personal.iter().all(|f| !f.is_empty()),
            "{name}: personal"
        );
    }
}

/// The valid session of account 1 with `role`, signed like the session issuer signs it.
fn session_jwt(role: &str) -> String {
    set_jwt_env();
    sign_like_core(
        &Claims::new("1", role, now() + 3600)
            .with_issuer_and_audience(SESSION_JWT_ISSUER, SESSION_JWT_AUDIENCE),
    )
}

/// The request of one operation, about the account `user_id`. No operation takes a body.
fn request(name: &str, user_id: i32) -> TestRequest {
    let (method, path) = name.split_once(' ').expect("METHOD /path");
    TestRequest::default()
        .method(method.parse().expect("HTTP method"))
        .uri(&path.replace("{userId}", &user_id.to_string()))
}

/// Status of the request, whether the extractor refused it or the handler answered.
macro_rules! status_of {
    ($app:expr, $request:expr) => {
        match try_call_service(&$app, $request.to_request()).await {
            Ok(response) => response.status().as_u16(),
            Err(error) => error.as_response_error().status_code().as_u16(),
        }
    };
}

#[actix_web::test]
async fn mair_1241_only_the_service_secret_passes_whatever_the_role() {
    set_jwt_env();
    // A database of its own: the allowed calls run a scan and erase an account.
    let db = isolated_db().await;
    let state =
        web::Data::new(AppState::new(UNREACHABLE_REDIS.to_owned(), db.url_as(API_ROLE)).await);
    let store = PgStore::new(state.get_smart_db().clone());
    let app = init_service(
        App::new()
            .app_data(state.clone())
            .app_data(web::Data::new(Connectors::from_env()))
            .app_data(web::Data::new(ServiceToken::new(SECRET).unwrap()))
            .service(health::health)
            .service(health::ready)
            .service(web::scope("/api").configure(config)),
    )
    .await;
    // Neither the seeded administrator (id 1) nor the last administrator: both are never erased.
    let user_id = i32::try_from(SeededUser::GroupOwner.id().await).expect("INT4 id");
    let matrix = matrix();
    let sessions: Vec<(&str, String)> = matrix
        .roles
        .iter()
        .map(|role| (role.as_str(), session_jwt(role)))
        .collect();
    let mut failures = Vec::new();

    for (name, op) in &matrix.operations {
        let anonymous = status_of!(app, request(name, user_id));
        if op.access == "public" {
            if anonymous == 401 || anonymous == 403 {
                failures.push(format!("{name}: public but got {anonymous}"));
            }
            continue;
        }
        if anonymous != 401 {
            failures.push(format!(
                "{name}: got {anonymous} without a credential, expected 401"
            ));
        }
        for (role, jwt) in &sessions {
            for (header, value) in [
                ("Authorization", format!("Bearer {jwt}")),
                (INTERNAL_TOKEN_HEADER, jwt.clone()),
            ] {
                let got = status_of!(app, request(name, user_id).insert_header((header, value)));
                if got != 401 {
                    failures.push(format!(
                        "{name}: {role} got {got} with its session in {header}, expected 401"
                    ));
                }
            }
        }
    }
    assert!(
        store
            .steps(user_id)
            .await
            .expect("read the steps")
            .is_empty(),
        "a refused call started an erasure"
    );

    // Allowed calls last, once an erasure exists for `GET /api/v1/erasures/{userId}` to read.
    store.ensure_steps(user_id).await.expect("create the steps");
    for (name, op) in &matrix.operations {
        if op.access != "service" {
            continue;
        }
        let got = status_of!(
            app,
            request(name, user_id).insert_header((INTERNAL_TOKEN_HEADER, SECRET))
        );
        if !(200..300).contains(&got) {
            failures.push(format!(
                "{name}: got {got} with the service secret, expected a success"
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "the API does not answer as access-matrix.yaml says:\n{}",
        failures.join("\n")
    );
}
