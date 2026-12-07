//! The routes under `/api` (mounted like `main.rs`, here `GET /api/v1/masking-patterns`, which
//! needs no database) only accept the service secret of the instance in `X-Internal-Token`. A
//! session JWT, even valid and with the role `service` (what an administrator gets by creating a
//! role of that name), is refused with `401`, as are a missing or wrong secret.
//!
//! Own test binary: it sets the process-wide JWT variables.

#[allow(dead_code)]
mod session_tokens;

use actix_web::{http::StatusCode, test, web, App};
use compliance_api::auth::{ServiceToken, INTERNAL_TOKEN_HEADER};
use mairie360_api_lib::jwt_manager::{Claims, SESSION_JWT_AUDIENCE, SESSION_JWT_ISSUER};
use session_tokens::{now, set_jwt_env, sign_like_core};

const ROUTE: &str = "/api/v1/masking-patterns";
const SECRET: &str = "integration-test-service-secret-0123456789";

/// A valid session token issued for account 1 with the role `service`.
fn session_jwt_with_role_service() -> String {
    set_jwt_env();
    sign_like_core(
        &Claims::new("1", "service", now() + 3600)
            .with_issuer_and_audience(SESSION_JWT_ISSUER, SESSION_JWT_AUDIENCE),
    )
}

async fn status_with(headers: &[(&str, String)]) -> (StatusCode, String) {
    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(ServiceToken::new(SECRET).unwrap()))
            .service(web::scope("/api").configure(compliance_api::endpoints::config)),
    )
    .await;
    let mut request = test::TestRequest::get().uri(ROUTE);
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
async fn mair_1309_the_service_secret_is_accepted() {
    let (status, body) = status_with(&[(INTERNAL_TOKEN_HEADER, SECRET.to_string())]).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.starts_with('['), "{body}");
}

#[actix_web::test]
async fn mair_1309_a_session_jwt_with_role_service_is_refused() {
    let jwt = session_jwt_with_role_service();
    for (case, headers) in [
        (
            "Authorization alone",
            vec![("Authorization", format!("Bearer {jwt}"))],
        ),
        (
            "JWT as the secret",
            vec![(INTERNAL_TOKEN_HEADER, jwt.clone())],
        ),
    ] {
        let (status, body) = status_with(&headers).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{case}");
        assert!(!body.contains(&jwt), "{case}: the token is echoed");
    }
}

#[actix_web::test]
async fn mair_1309_a_missing_or_wrong_secret_is_refused() {
    for (case, headers) in [
        ("no header", vec![]),
        (
            "wrong secret",
            vec![(INTERNAL_TOKEN_HEADER, SECRET.replace('i', "j"))],
        ),
        (
            "truncated secret",
            vec![(INTERNAL_TOKEN_HEADER, SECRET[1..].to_string())],
        ),
    ] {
        let (status, body) = status_with(&headers).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{case}");
        assert!(!body.contains(SECRET), "{case}: the secret is echoed");
    }
}

#[actix_web::test]
async fn mair_1309_routes_built_without_the_secret_refuse_everything() {
    let app = test::init_service(
        App::new().service(web::scope("/api").configure(compliance_api::endpoints::config)),
    )
    .await;
    let request = test::TestRequest::get()
        .uri(ROUTE)
        .insert_header((INTERNAL_TOKEN_HEADER, SECRET))
        .to_request();
    let status = match test::try_call_service(&app, request).await {
        Ok(response) => response.status(),
        Err(error) => error.as_response_error().status_code(),
    };
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}
