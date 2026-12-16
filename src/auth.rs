//! Service-to-service authentication.
//!
//! Only other services of the instance call the compliance service (the business API to request
//! an erasure, the OpenTelemetry Collector for the masking patterns, the platform's CronJob for a
//! scan): no agent ever does. They present a secret shared with this service, in the
//! [`INTERNAL_TOKEN_HEADER`] header, the same model as the internal routes of Auth_API. The secret
//! comes from [`SERVICE_TOKEN_ENV`] (at least [`MIN_SERVICE_TOKEN_LENGTH`] characters) and the API
//! refuses to start without it.
//!
//! No JWT is accepted here: a session token is issued to agents, and an agent able to give itself
//! a role named `service` must not reach the irreversible erasure. The `Authorization` header is
//! ignored altogether.

use actix_web::dev::Payload;
use actix_web::{error::ErrorUnauthorized, web, Error, FromRequest, HttpRequest};
use std::future::{ready, Ready};
use subtle::ConstantTimeEq;

/// Header carrying the service secret.
pub const INTERNAL_TOKEN_HEADER: &str = "X-Internal-Token";

/// Environment variable holding the service secret.
pub const SERVICE_TOKEN_ENV: &str = "COMPLIANCE_API_TOKEN";

/// Shortest secret accepted: 32 characters (`openssl rand -hex 32` gives 64).
pub const MIN_SERVICE_TOKEN_LENGTH: usize = 32;

/// Identity given to every caller holding the secret: the secret is shared by the services of the
/// instance, it does not tell them apart.
pub const INTERNAL_CALLER: &str = "internal";

/// Answer of every refused call: short, never the presented value.
const REFUSED: &str = "Missing or invalid service token.";

/// The service secret the callers must present.
#[derive(Clone)]
pub struct ServiceToken(String);

impl ServiceToken {
    /// # Errors
    ///
    /// When `secret` (trimmed) is shorter than [`MIN_SERVICE_TOKEN_LENGTH`] characters, or holds a
    /// character a header value cannot carry as is (anything but visible ASCII): the API would
    /// start and refuse every call.
    pub fn new(secret: &str) -> Result<Self, String> {
        let secret = secret.trim();
        if secret.chars().count() < MIN_SERVICE_TOKEN_LENGTH {
            return Err(format!(
                "{SERVICE_TOKEN_ENV} must be at least {MIN_SERVICE_TOKEN_LENGTH} characters"
            ));
        }
        if !secret.bytes().all(|byte| byte.is_ascii_graphic()) {
            return Err(format!(
                "{SERVICE_TOKEN_ENV} must only hold visible ASCII characters, without spaces"
            ));
        }
        Ok(Self(secret.to_string()))
    }

    /// The secret of [`SERVICE_TOKEN_ENV`], read through `lookup` (`get_env_var` in `main.rs`).
    ///
    /// # Errors
    ///
    /// When the variable is unset, empty or too short: the API must not start, every route under
    /// `/api` would be unreachable or guarded by a guessable secret.
    pub fn from_env(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, String> {
        match lookup(SERVICE_TOKEN_ENV) {
            Some(secret) if !secret.trim().is_empty() => Self::new(&secret),
            _ => Err(format!("{SERVICE_TOKEN_ENV} is not set")),
        }
    }

    /// Whether `candidate` is the secret, compared in constant time.
    #[must_use]
    pub fn matches(&self, candidate: &str) -> bool {
        self.0.as_bytes().ct_eq(candidate.as_bytes()).into()
    }
}

// The secret never reaches a log line.
impl std::fmt::Debug for ServiceToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ServiceToken(***)")
    }
}

/// The authenticated calling service. Always [`INTERNAL_CALLER`]: see there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceCaller(pub String);

/// Checks the value of [`INTERNAL_TOKEN_HEADER`] against the expected secret. Without an expected
/// secret (an app built without the [`ServiceToken`] data) every call is refused.
///
/// # Errors
///
/// A short reason, never the presented value.
pub fn verify(
    expected: Option<&ServiceToken>,
    presented: Option<&str>,
) -> Result<ServiceCaller, &'static str> {
    match (expected, presented) {
        (Some(expected), Some(presented)) if expected.matches(presented) => {
            Ok(ServiceCaller(INTERNAL_CALLER.to_owned()))
        }
        _ => Err(REFUSED),
    }
}

impl FromRequest for ServiceCaller {
    type Error = Error;
    type Future = Ready<Result<Self, Self::Error>>;

    fn from_request(req: &HttpRequest, _: &mut Payload) -> Self::Future {
        let expected = req.app_data::<web::Data<ServiceToken>>();
        let presented = req
            .headers()
            .get(INTERNAL_TOKEN_HEADER)
            .and_then(|v| v.to_str().ok());
        ready(verify(expected.map(|data| data.get_ref()), presented).map_err(ErrorUnauthorized))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use actix_web::http::StatusCode;
    use actix_web::test::TestRequest;
    use jsonwebtoken::{encode, Algorithm, Header};
    use mairie360_api_lib::jwt_manager::{
        parse_public_keys, parse_signing_key, SESSION_JWT_AUDIENCE, SESSION_JWT_ISSUER,
    };
    use mairie360_api_lib::test_setup::http_setup::{test_jwt_private_key, TEST_JWT_PUBLIC_KEY};
    use serde_json::json;

    const SECRET: &str = "0123456789abcdef0123456789abcdef";

    fn token() -> ServiceToken {
        ServiceToken::new(SECRET).unwrap()
    }

    /// Runs the extractor on `request`, with the expected secret registered like `main.rs` does.
    async fn extract(request: TestRequest) -> Result<ServiceCaller, StatusCode> {
        let req = request.app_data(web::Data::new(token())).to_http_request();
        ServiceCaller::from_request(&req, &mut Payload::None)
            .await
            .map_err(|error| error.as_response_error().status_code())
    }

    /// A session token signed like the session issuer signs it (EdDSA, the lib's test key pair),
    /// valid, with the role `service`: what an administrator could get by naming a role `service`.
    fn session_jwt_with_role_service() -> String {
        let exp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 600;
        let claims = json!({
            "sub": "1",
            "role": "service",
            "exp": exp,
            "iss": SESSION_JWT_ISSUER,
            "aud": SESSION_JWT_AUDIENCE,
        });
        let keys = parse_public_keys(TEST_JWT_PUBLIC_KEY).unwrap();
        let key = parse_signing_key(&test_jwt_private_key(), &keys).unwrap();
        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = Some(key.kid().to_owned());
        encode(&header, &claims, key.encoding_key()).unwrap()
    }

    #[actix_web::test]
    async fn mair_1309_the_exact_secret_is_accepted() {
        let caller = extract(TestRequest::default().insert_header((INTERNAL_TOKEN_HEADER, SECRET)))
            .await
            .unwrap();
        assert_eq!(caller, ServiceCaller(INTERNAL_CALLER.to_owned()));
    }

    #[actix_web::test]
    async fn mair_1309_a_missing_header_is_refused() {
        assert_eq!(
            extract(TestRequest::default()).await,
            Err(StatusCode::UNAUTHORIZED)
        );
    }

    #[actix_web::test]
    async fn mair_1309_a_wrong_secret_is_refused() {
        let wrong = "fedcba9876543210fedcba9876543210";
        assert_eq!(wrong.len(), SECRET.len());
        assert_eq!(
            extract(TestRequest::default().insert_header((INTERNAL_TOKEN_HEADER, wrong))).await,
            Err(StatusCode::UNAUTHORIZED)
        );
    }

    #[actix_web::test]
    async fn mair_1309_a_secret_of_the_wrong_length_is_refused() {
        for candidate in [
            String::new(),
            SECRET[..31].to_string(),
            format!("{SECRET}0"),
            format!(" {SECRET}"),
        ] {
            assert_eq!(
                extract(
                    TestRequest::default()
                        .insert_header((INTERNAL_TOKEN_HEADER, candidate.clone()))
                )
                .await,
                Err(StatusCode::UNAUTHORIZED),
                "{candidate:?}"
            );
        }
    }

    #[actix_web::test]
    async fn mair_1309_a_session_jwt_with_role_service_is_refused() {
        let jwt = session_jwt_with_role_service();
        // In `Authorization`, without the header.
        assert_eq!(
            extract(
                TestRequest::default().insert_header(("Authorization", format!("Bearer {jwt}")))
            )
            .await,
            Err(StatusCode::UNAUTHORIZED)
        );
        // In the header itself.
        assert_eq!(
            extract(TestRequest::default().insert_header((INTERNAL_TOKEN_HEADER, jwt))).await,
            Err(StatusCode::UNAUTHORIZED)
        );
    }

    #[actix_web::test]
    async fn mair_1309_without_a_configured_secret_every_call_is_refused() {
        let req = TestRequest::default()
            .insert_header((INTERNAL_TOKEN_HEADER, SECRET))
            .to_http_request();
        let refused = ServiceCaller::from_request(&req, &mut Payload::None)
            .await
            .unwrap_err();
        assert_eq!(
            refused.as_response_error().status_code(),
            StatusCode::UNAUTHORIZED
        );
    }

    #[actix_web::test]
    async fn mair_1309_the_refusal_is_plain_text_without_the_token() {
        let presented = "a-presented-value-that-must-not-be-echoed";
        let error = verify(Some(&token()), Some(presented)).unwrap_err();
        assert!(!error.contains(presented));
        let response = ErrorUnauthorized(error).error_response();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(response
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.starts_with("text/plain")));
    }

    #[test]
    fn mair_1309_startup_refuses_a_missing_or_short_secret() {
        assert!(ServiceToken::from_env(|_| None).is_err());
        assert!(ServiceToken::from_env(|_| Some("   ".to_string())).is_err());
        assert!(ServiceToken::from_env(|_| Some(SECRET[..31].to_string())).is_err());
        assert!(ServiceToken::from_env(|name| {
            (name == SERVICE_TOKEN_ENV).then(|| SECRET.to_string())
        })
        .is_ok());
        // Another variable does not stand in for it.
        assert!(ServiceToken::from_env(|name| {
            (name == "INTERNAL_API_TOKEN").then(|| SECRET.to_string())
        })
        .is_err());
    }

    #[test]
    fn mair_1309_startup_refuses_a_secret_a_header_cannot_carry() {
        assert!(ServiceToken::new(&"é".repeat(32)).is_err());
        assert!(ServiceToken::new(&format!("{SECRET} b")).is_err());
        assert!(ServiceToken::new(&format!("{SECRET}\u{7f}")).is_err());
        assert!(ServiceToken::new(&format!("  {SECRET}'~!  ")).is_ok());
    }

    #[test]
    fn mair_1309_the_secret_is_not_printed() {
        assert!(!format!("{:?}", token()).contains(SECRET));
        let error = ServiceToken::new("short").unwrap_err();
        assert!(!error.contains("short"));
    }
}
