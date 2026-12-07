//! The GDPR marker journey and usage simulation are wired like in API_template: the promotion
//! gates of mairie360/CICD (`gdpr-marker`, `gdpr-simulation`) find their files, the journey reaches
//! this service with its service secret, and no request line it sends can carry a marker value in
//! its path (the request log keeps the path, never the query string).

use std::fs;
use std::os::unix::fs::PermissionsExt;
use yaml_serde::Value;

fn yaml(path: &str) -> Value {
    yaml_serde::from_str(&fs::read_to_string(path).unwrap_or_else(|e| panic!("{path}: {e}")))
        .unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn text(path: &str) -> String {
    fs::read_to_string(path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

#[test]
fn mair_1319_the_marker_journey_targets_this_service_with_its_secret() {
    let journey = yaml("gdpr-marker.yaml");
    assert_eq!(journey["version"].as_u64(), Some(1));
    assert_eq!(journey["target"].as_str(), Some("http://compliance:3004"));
    assert_eq!(journey["wait"].as_str(), Some("/ready"));
    let env: Vec<&str> = journey["env"]
        .as_sequence()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(env, ["COMPLIANCE_API_TOKEN"]);

    let steps = journey["steps"].as_sequence().expect("steps");
    assert!(steps.len() >= 5, "a journey with its deliberate errors");
    let mut deliberate_errors = 0;
    for step in steps {
        let name = step["name"].as_str().expect("name");
        let path = step["request"]["path"].as_str().expect("path");
        assert!(path.starts_with("/api/v1/"), "{name}: {path}");
        // The request log keeps the path: a marker value only goes after `?` or in the body.
        let before_query = path.split('?').next().unwrap();
        assert!(
            !before_query.contains("{{"),
            "{name}: marker in the path {path}"
        );
        let expect = step["expect"].as_sequence().expect("expect");
        if expect.iter().any(|s| s.as_u64().is_some_and(|s| s >= 400)) {
            deliberate_errors += 1;
        }
    }
    assert!(
        deliberate_errors >= 4,
        "deliberate errors: {deliberate_errors}"
    );
}

#[test]
fn mair_1319_the_simulation_plays_the_marker_journey() {
    let simulation = yaml("gdpr-simulation.yaml");
    assert_eq!(simulation["version"].as_u64(), Some(1));
    assert_eq!(simulation["journey"].as_str(), Some("gdpr-marker.yaml"));
    assert_eq!(simulation["erased"].as_u64(), Some(0));
}

#[test]
fn mair_1319_the_gdpr_stacks_run_the_published_image_and_pass_the_secret() {
    for (file, runner, journey) in [
        (
            "docker-compose-gdpr-marker.yml",
            "gdpr-marker",
            "gdpr-marker.yaml",
        ),
        (
            "docker-compose-gdpr-simulation.yml",
            "gdpr-simulation",
            "gdpr-simulation.yaml",
        ),
    ] {
        let compose = yaml(file);
        let services = &compose["services"];
        assert!(
            services["compliance"]["image"]
                .as_str()
                .is_some_and(|i| i.starts_with("${IMAGE_REF:?")),
            "{file}: the API under test is IMAGE_REF"
        );
        assert!(
            services["compliance"]["ports"].is_null(),
            "{file}: no published port"
        );
        let runner = &services[runner];
        assert!(
            runner["environment"]["COMPLIANCE_API_TOKEN"]
                .as_str()
                .is_some_and(|v| v.starts_with("${COMPLIANCE_API_TOKEN:?")),
            "{file}: the runner gets the secret of the run"
        );
        let volumes: Vec<&str> = runner["volumes"]
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(
            volumes
                .iter()
                .any(|v| v.starts_with(&format!("./{journey}:"))),
            "{file}: {volumes:?}"
        );
    }
    let simulation = yaml("docker-compose-gdpr-simulation.yml");
    assert_eq!(simulation["name"].as_str(), Some("compliance-api-gdpr-sim"));
}

#[test]
fn mair_1319_the_gdpr_scripts_are_executable_and_check_the_secret_in_the_logs() {
    for (script, compose) in [
        ("gdpr_marker_test.sh", "docker-compose-gdpr-marker.yml"),
        (
            "gdpr_simulation_test.sh",
            "docker-compose-gdpr-simulation.yml",
        ),
    ] {
        let mode = fs::metadata(script).unwrap().permissions().mode();
        assert_ne!(mode & 0o111, 0, "{script} is executable");
        let body = text(script);
        assert!(
            body.contains(&format!("COMPOSE_FILE=\"{compose}\"")),
            "{script}"
        );
        assert!(
            body.contains("source \"$(dirname \"$0\")/test_secrets.sh\""),
            "{script}"
        );
        assert!(
            body.contains("grep -qF -- \"$COMPLIANCE_API_TOKEN\""),
            "{script}: the service secret must not reach the logs"
        );
    }
}

#[test]
fn mair_1319_the_request_log_never_writes_the_query_string() {
    let main = text("src/main.rs");
    assert!(
        !main.contains("middleware::Logger::default()"),
        "actix's default log writes the query string"
    );
    assert!(main.contains(".wrap(request_logger())"));
    assert!(main.contains("TracingLogger::<RedactedRootSpanBuilder>::new()"));
    assert!(main.contains(".wrap(from_fn(hide_query))"));
}
