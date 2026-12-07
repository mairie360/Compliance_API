//! `access-matrix.yaml` covers every operation of the `OpenAPI`, and the API answers as it says:
//! every `service` operation refuses a call without the service secret, with a wrong one, and with
//! an agent's session token (in `Authorization` or in `X-Internal-Token`), with `401` and without
//! echoing what it received. The refusal comes before any database access, so the app is built
//! without `AppState`.
//!
//! Own test binary: it sets the process-wide JWT variables.

#[allow(dead_code)]
mod session_tokens;

use actix_web::{http::StatusCode, test, web, App};
use compliance_api::auth::{ServiceToken, INTERNAL_TOKEN_HEADER};
use compliance_api::endpoints::swagger::ApiDoc;
use mairie360_api_lib::jwt_manager::{Claims, SESSION_JWT_AUDIENCE, SESSION_JWT_ISSUER};
use serde::Deserialize;
use serde_json::Value;
use session_tokens::{now, set_jwt_env, sign_like_core};
use std::collections::{BTreeMap, BTreeSet};
use utoipa::OpenApi;

const MATRIX: &str = include_str!("../access-matrix.yaml");
const SECRET: &str = "access-matrix-test-service-secret-0123456789";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Matrix {
    version: u32,
    api: String,
    operations: BTreeMap<String, Operation>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Operation {
    access: String,
    #[serde(default)]
    callers: Vec<String>,
    #[serde(default)]
    #[allow(dead_code)]
    personal: Vec<String>,
    #[allow(dead_code)]
    note: Option<String>,
}

fn matrix() -> Matrix {
    yaml_serde::from_str(MATRIX).expect("access-matrix.yaml is valid")
}

fn spec() -> Value {
    serde_json::to_value(ApiDoc::openapi()).unwrap()
}

/// "METHOD /path" of every operation of the spec, with whether it declares a security scheme.
fn spec_operations(spec: &Value) -> BTreeMap<String, bool> {
    let mut operations = BTreeMap::new();
    for (path, item) in spec["paths"].as_object().unwrap() {
        for method in ["get", "post", "put", "patch", "delete"] {
            if let Some(op) = item.get(method) {
                // An operation without its own `security` uses the top-level one.
                let public = op["security"].as_array().is_some_and(Vec::is_empty);
                operations.insert(format!("{} {path}", method.to_uppercase()), !public);
            }
        }
    }
    operations
}

#[core::prelude::v1::test]
fn mair_1320_the_matrix_covers_every_operation_of_the_spec() {
    let matrix = matrix();
    assert_eq!((matrix.version, matrix.api.as_str()), (1, "compliance"));
    let spec = spec_operations(&spec());
    let in_spec: BTreeSet<&String> = spec.keys().collect();
    let listed: BTreeSet<&String> = matrix.operations.keys().collect();
    let missing: Vec<_> = in_spec.difference(&listed).collect();
    let unknown: Vec<_> = listed.difference(&in_spec).collect();
    assert!(
        missing.is_empty(),
        "operations of the OpenAPI missing from access-matrix.yaml: {missing:?}"
    );
    assert!(
        unknown.is_empty(),
        "operations of access-matrix.yaml that the OpenAPI does not have: {unknown:?}"
    );
    for (name, op) in &matrix.operations {
        assert!(
            ["public", "service"].contains(&op.access.as_str()),
            "{name}: access"
        );
        // The spec says the same: a `service` operation requires the `internal_token` scheme,
        // a public one declares none.
        assert_eq!(
            spec[name],
            op.access == "service",
            "{name}: security of the spec"
        );
        if op.access == "service" {
            assert!(!op.callers.is_empty(), "{name}: who calls it");
            assert!(
                name.contains(" /api/"),
                "{name}: service routes live under /api"
            );
        }
    }
}

/// A valid session token of account 1, as Core signs it.
fn agent_session_jwt(role: &str) -> String {
    set_jwt_env();
    sign_like_core(
        &Claims::new("1", role, now() + 3600)
            .with_issuer_and_audience(SESSION_JWT_ISSUER, SESSION_JWT_AUDIENCE),
    )
}

/// The path of an operation with its parameters filled in.
fn concrete(path: &str) -> String {
    path.replace("{userId}", "2")
}

async fn call(method: &str, path: &str, headers: &[(&str, String)]) -> (StatusCode, String) {
    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(ServiceToken::new(SECRET).unwrap()))
            .service(web::scope("/api").configure(compliance_api::endpoints::config)),
    )
    .await;
    let mut request = match method {
        "GET" => test::TestRequest::get(),
        "POST" => test::TestRequest::post(),
        "PUT" => test::TestRequest::put(),
        "PATCH" => test::TestRequest::patch(),
        "DELETE" => test::TestRequest::delete(),
        other => panic!("method {other}"),
    }
    .uri(path);
    for (name, value) in headers {
        request = request.insert_header((*name, value.clone()));
    }
    let response = match test::try_call_service(&app, request.to_request()).await {
        Ok(response) => response.map_into_boxed_body().into_parts().1,
        Err(error) => error.error_response(),
    };
    let status = response.status();
    let body = actix_web::body::to_bytes(response.into_body())
        .await
        .expect("readable body");
    (status, String::from_utf8_lossy(&body).into_owned())
}

#[actix_web::test]
async fn mair_1320_every_service_operation_refuses_whoever_lacks_the_secret() {
    let admin = agent_session_jwt("Admin");
    let service_role = agent_session_jwt("service");
    let cases: Vec<(&str, Vec<(&str, String)>)> = vec![
        ("no header", vec![]),
        (
            "wrong secret",
            vec![(INTERNAL_TOKEN_HEADER, SECRET.replace('s', "z"))],
        ),
        (
            "administrator session",
            vec![("Authorization", format!("Bearer {admin}"))],
        ),
        (
            "session with the role service",
            vec![("Authorization", format!("Bearer {service_role}"))],
        ),
        (
            "session token as the secret",
            vec![(INTERNAL_TOKEN_HEADER, admin.clone())],
        ),
    ];
    let service_operations: Vec<String> = matrix()
        .operations
        .into_iter()
        .filter(|(_, op)| op.access == "service")
        .map(|(name, _)| name)
        .collect();
    assert!(!service_operations.is_empty());
    for operation in &service_operations {
        let (method, path) = operation.split_once(' ').unwrap();
        for (case, headers) in &cases {
            let (status, body) = call(method, &concrete(path), headers).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{operation}: {case}");
            for (_, value) in headers {
                assert!(
                    !body.contains(value.as_str()),
                    "{operation}: {case}: echoed"
                );
            }
        }
    }
}
