use crate::auth::INTERNAL_TOKEN_HEADER;
use crate::endpoints::health::HealthDoc;
use crate::endpoints::v1::doc::V1Doc;
use utoipa::openapi::security::{ApiKey, ApiKeyValue, SecurityRequirement, SecurityScheme};
use utoipa::{Modify, OpenApi};

/// Name of the security scheme declared in the spec: the service secret in `X-Internal-Token`.
pub const SERVICE_TOKEN_AUTH: &str = "internal_token";

/// Path prefix of the routes whose handlers take a `ServiceCaller` (`auth.rs`).
const PROTECTED_PREFIX: &str = "/api/";

/// Environment variable that serves Swagger UI (`/swagger-ui/`) and the OpenAPI document
/// (`/api-docs/openapi.json`) when set to `true`. Dev and test stacks set it (ZAP, k6 and newman
/// read the spec from the running API); production leaves it unset, consumers get the contract from
/// the published `@mairie360/<name>-api-openapi` package.
pub const API_DOCS_ENABLED: &str = "API_DOCS_ENABLED";

/// Whether the value of [`API_DOCS_ENABLED`] enables the docs: only `true` (case-insensitive) does,
/// an absent or any other value keeps them off.
#[must_use]
pub fn api_docs_enabled(value: Option<&str>) -> bool {
    value.is_some_and(|v| v.trim().eq_ignore_ascii_case("true"))
}

#[derive(OpenApi)]
#[openapi(
    nest(
        (path = "/api/v1", api = V1Doc),
        (path = "/", api = HealthDoc),
    ),
    modifiers(&SecurityAddon)
)]
pub struct ApiDoc;

/// Declares the authentication of every operation, mirroring the `main.rs` wiring: the
/// `internal_token` scheme (an API key in the `X-Internal-Token` header) is required at the top
/// level (every `/api/**` handler takes a `ServiceCaller`), and each operation outside `/api/` is
/// marked public with `security: []`.
///
/// The ZAP OpenAPI coverage gate (mairie360/CICD `tests/zap/zap_hooks.py`) reads this to tell
/// which operations must be reached with a non-401/403 answer, and consumers see which routes
/// need a token.
struct SecurityAddon;

impl Modify for SecurityAddon {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        openapi
            .components
            .get_or_insert_with(Default::default)
            .add_security_scheme(
                SERVICE_TOKEN_AUTH,
                SecurityScheme::ApiKey(ApiKey::Header(ApiKeyValue::with_description(
                    INTERNAL_TOKEN_HEADER,
                    "Secret shared by the services of the instance (`COMPLIANCE_API_TOKEN`, at \
                     least 32 characters), compared in constant time. No JWT is accepted: a \
                     missing or wrong secret answers 401, whatever the `Authorization` header.",
                ))),
            );
        openapi.security = Some(vec![SecurityRequirement::new(
            SERVICE_TOKEN_AUTH,
            Vec::<String>::new(),
        )]);

        for (path, item) in openapi.paths.paths.iter_mut() {
            if path.starts_with(PROTECTED_PREFIX) {
                continue;
            }
            let operations = [
                &mut item.get,
                &mut item.put,
                &mut item.post,
                &mut item.delete,
                &mut item.options,
                &mut item.head,
                &mut item.patch,
                &mut item.trace,
            ];
            for operation in operations.into_iter().flatten() {
                operation.security = Some(Vec::new());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn spec() -> Value {
        serde_json::from_str(&ApiDoc::openapi().to_json().unwrap()).unwrap()
    }

    #[test]
    fn api_docs_are_off_unless_explicitly_enabled() {
        assert!(api_docs_enabled(Some("true")));
        assert!(api_docs_enabled(Some(" TRUE ")));
        assert!(!api_docs_enabled(None));
        assert!(!api_docs_enabled(Some("")));
        assert!(!api_docs_enabled(Some("1")));
        assert!(!api_docs_enabled(Some("false")));
    }

    #[test]
    fn mair_1309_declares_the_service_token_header_scheme_at_the_top_level() {
        let spec = spec();
        let scheme = &spec["components"]["securitySchemes"][SERVICE_TOKEN_AUTH];
        assert_eq!(scheme["type"], "apiKey");
        assert_eq!(scheme["in"], "header");
        assert_eq!(scheme["name"], INTERNAL_TOKEN_HEADER);
        assert_eq!(
            spec["security"],
            serde_json::json!([{ SERVICE_TOKEN_AUTH: [] }])
        );
        // No bearer scheme is left: a JWT is never a credential of this API.
        assert_eq!(
            spec["components"]["securitySchemes"]
                .as_object()
                .map(|schemes| schemes.len()),
            Some(1)
        );
    }

    #[test]
    fn marks_every_operation_outside_api_as_public() {
        let spec = spec();
        for (path, item) in spec["paths"].as_object().unwrap() {
            if path.starts_with(PROTECTED_PREFIX) {
                continue;
            }
            for (method, operation) in item.as_object().unwrap() {
                assert_eq!(
                    operation["security"],
                    serde_json::json!([]),
                    "{method} {path} should be public"
                );
            }
        }
    }
}
