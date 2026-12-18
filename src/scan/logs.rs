//! Scan of the stored logs (MAIR-1364). The collector masks what its precise patterns
//! (`masking-patterns.yaml`) match before the logs reach Cockpit; this scan reads them back with
//! deliberately wide patterns (`broad-log-patterns.yaml`) to find what slipped through. Every match
//! is LISTED in the compliance journal (data type, source, date of the line, the line masked): never
//! the value, nothing is erased, no line is modified (the source is only ever queried with `GET`).
//! A human reads the list (`GET /api/v1/log-findings`) and decides.
//!
//! Optional, like the other connectors: without `COCKPIT_LOGS_URL` and `COCKPIT_LOGS_TOKEN` the scan
//! does not run. Each run reads the window since the previous one (the journal keeps its end in a
//! `log_scan_window` entry, written in the same transaction as the findings), so a line is listed once.

use crate::masking::mask;
use crate::store::{Action, ComplianceStore, Finding, JournalEntry, Storage, StoreError};
use async_trait::async_trait;
use regex::Regex;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::sync::LazyLock;

const SOURCE: &str = include_str!("../../broad-log-patterns.yaml");

/// Kind of the journal entry that records the end of the window a scan read.
pub const WINDOW_KIND: &str = "log_scan_window";
/// Prefix of the kind of a finding (`log_email`).
pub const KIND_PREFIX: &str = "log_";
/// First window of an instance: the last 24 hours.
pub const DEFAULT_LOOKBACK_SECONDS: i64 = 24 * 3600;
/// A scan that did not run for longer than this only catches up on this much.
pub const MAX_CATCH_UP_SECONDS: i64 = 7 * 24 * 3600;
/// Lines read by one scan; the next scan goes on from the last one read.
pub const DEFAULT_MAX_LINES: usize = 20_000;
/// Characters of a masked line kept in the journal.
const EXCERPT_CHARS: usize = 300;
const PAGE_LINES: usize = 1000;

#[derive(Deserialize)]
struct PatternFile {
    version: u32,
    patterns: Vec<BroadPattern>,
}

#[derive(Deserialize)]
struct BroadPattern {
    name: String,
    regex: String,
}

/// The broad patterns, compiled.
static BROAD: LazyLock<Vec<(String, Regex)>> = LazyLock::new(|| {
    let file: PatternFile = yaml_serde::from_str(SOURCE).expect("broad-log-patterns.yaml is valid");
    assert_eq!(file.version, 1, "broad-log-patterns.yaml version");
    file.patterns
        .into_iter()
        .map(|p| {
            let regex = Regex::new(&p.regex).expect("valid broad pattern");
            (p.name, regex)
        })
        .collect()
});

/// The names of the broad patterns.
#[must_use]
pub fn pattern_names() -> Vec<&'static str> {
    BROAD.iter().map(|(name, _)| name.as_str()).collect()
}

/// A line read from the log store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogLine {
    /// Nanoseconds since the epoch.
    pub timestamp_ns: i64,
    /// Where it was written (`namespace/pod/container`), never part of the line.
    pub source: String,
    pub line: String,
}

/// Read-only access to the stored logs.
// async_trait marks the boxed futures `#[must_use]` again.
#[allow(clippy::double_must_use)]
#[async_trait]
pub trait LogSource: Send + Sync {
    /// The lines in `[from_ns, to_ns]`, oldest first, at most `max` of them.
    ///
    /// # Errors
    ///
    /// A short reason, never a line.
    async fn lines(&self, from_ns: i64, to_ns: i64, max: usize) -> Result<Vec<LogLine>, String>;
}

/// The Loki API of a Cockpit logs data source.
pub struct LokiLogSource {
    base_url: String,
    token: String,
    selector: String,
    client: reqwest::Client,
    page_lines: usize,
}

#[derive(Deserialize)]
struct LokiResponse {
    data: LokiData,
}

#[derive(Deserialize)]
struct LokiData {
    result: Vec<LokiStream>,
}

#[derive(Deserialize)]
struct LokiStream {
    stream: BTreeMap<String, String>,
    values: Vec<(String, String)>,
}

/// Labels that say where a line was written, in the order they are joined.
const SOURCE_LABELS: [&str; 6] = [
    "k8s_namespace_name",
    "k8s_pod_name",
    "k8s_container_name",
    "service_name",
    "log_source",
    "log_file_name",
];

fn source_of(labels: &BTreeMap<String, String>) -> String {
    let parts: Vec<&str> = SOURCE_LABELS
        .iter()
        .filter_map(|label| labels.get(*label).map(String::as_str))
        .filter(|v| !v.is_empty())
        .collect();
    if parts.is_empty() {
        "unknown".to_owned()
    } else {
        parts.join("/").chars().take(255).collect()
    }
}

impl LokiLogSource {
    /// `COCKPIT_LOGS_URL` (base URL of the logs data source) and `COCKPIT_LOGS_TOKEN` (a Cockpit
    /// token that can read logs, sent as `X-Token`); `COCKPIT_LOGS_SELECTOR` (LogQL stream selector,
    /// every stream by default).
    #[must_use]
    pub fn from_env(var: &dyn Fn(&str) -> Option<String>) -> Option<Self> {
        let url = var("COCKPIT_LOGS_URL")?;
        let Some(token) = var("COCKPIT_LOGS_TOKEN") else {
            tracing::warn!(
                "COCKPIT_LOGS_URL is set without COCKPIT_LOGS_TOKEN: the log scan is off"
            );
            return None;
        };
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            .build()
            .ok()?;
        Some(Self {
            base_url: url.trim_end_matches('/').to_owned(),
            token,
            selector: var("COCKPIT_LOGS_SELECTOR")
                .unwrap_or_else(|| r#"{k8s_namespace_name=~".+"}"#.to_owned()),
            client,
            page_lines: PAGE_LINES,
        })
    }

    /// Same as [`Self::from_env`] with explicit values (tests).
    #[must_use]
    pub fn new(base_url: &str, token: &str, selector: &str) -> Self {
        Self {
            base_url: base_url.trim_end_matches('/').to_owned(),
            token: token.to_owned(),
            selector: selector.to_owned(),
            client: reqwest::Client::new(),
            page_lines: PAGE_LINES,
        }
    }

    /// Lines asked per request (tests).
    #[must_use]
    pub const fn with_page_lines(mut self, page_lines: usize) -> Self {
        self.page_lines = page_lines;
        self
    }
}

#[async_trait]
impl LogSource for LokiLogSource {
    async fn lines(&self, from_ns: i64, to_ns: i64, max: usize) -> Result<Vec<LogLine>, String> {
        let mut out: Vec<LogLine> = Vec::new();
        let mut start = from_ns;
        while out.len() < max && start <= to_ns {
            let limit = self.page_lines.min(max - out.len());
            let response = self
                .client
                .get(format!("{}/loki/api/v1/query_range", self.base_url))
                .header("X-Token", &self.token)
                .query(&[
                    ("query", self.selector.as_str()),
                    ("start", &start.to_string()),
                    ("end", &to_ns.to_string()),
                    ("limit", &limit.to_string()),
                    ("direction", "forward"),
                ])
                .send()
                .await
                .map_err(|_| "log store unreachable".to_owned())?;
            if !response.status().is_success() {
                return Err(format!("log store answered {}", response.status().as_u16()));
            }
            let body: LokiResponse = response
                .json()
                .await
                .map_err(|_| "log store answer unreadable".to_owned())?;
            let mut page: Vec<LogLine> = Vec::new();
            for stream in body.data.result {
                let source = source_of(&stream.stream);
                for (ts, line) in stream.values {
                    let timestamp_ns = ts
                        .parse::<i64>()
                        .map_err(|_| "log store timestamp unreadable".to_owned())?;
                    page.push(LogLine {
                        timestamp_ns,
                        source: source.clone(),
                        line,
                    });
                }
            }
            let received = page.len();
            let Some(last) = page.iter().map(|l| l.timestamp_ns).max() else {
                break;
            };
            page.sort_by_key(|l| l.timestamp_ns);
            out.extend(page);
            if received < limit {
                break;
            }
            start = last + 1;
        }
        out.truncate(max);
        Ok(out)
    }
}

/// One match of a broad pattern in a line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LineMatch {
    pub pattern: String,
    /// The line with the precise patterns and every broad match replaced, cut to a short excerpt:
    /// never the value.
    pub masked_line: String,
}

/// The broad patterns that match `line`, each with the masked line.
#[must_use]
pub fn scan_line(line: &str) -> Vec<LineMatch> {
    let hits: Vec<&str> = BROAD
        .iter()
        .filter(|(_, regex)| regex.is_match(line))
        .map(|(name, _)| name.as_str())
        .collect();
    if hits.is_empty() {
        return vec![];
    }
    let mut masked = mask(line);
    for (name, regex) in BROAD.iter() {
        masked = regex
            .replace_all(&masked, format!("<{name}>").as_str())
            .into_owned();
    }
    let masked_line: String = masked.chars().take(EXCERPT_CHARS).collect();
    hits.into_iter()
        .map(|pattern| LineMatch {
            pattern: pattern.to_owned(),
            masked_line: masked_line.clone(),
        })
        .collect()
}

/// `2026-12-18T10:00:00.000000000Z` for nanoseconds since the epoch.
#[must_use]
pub fn format_time(timestamp_ns: i64) -> String {
    let secs = timestamp_ns.div_euclid(1_000_000_000);
    let nanos = timestamp_ns.rem_euclid(1_000_000_000);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    // Civil date from days since 1970-01-01 (H. Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{nanos:09}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// The cause hint of a finding: the date of the line and the pattern that matched.
#[must_use]
pub fn finding_hint(timestamp_ns: i64, pattern: &str) -> String {
    format!("log_time={};pattern={pattern}", format_time(timestamp_ns))
}

/// The date of the line, from the hint of a finding.
#[must_use]
pub fn log_time_of(hint: &str) -> Option<&str> {
    hint.split(';')
        .find_map(|part| part.strip_prefix("log_time="))
}

/// The hint of the window entry.
#[must_use]
pub fn window_hint(until_ns: i64) -> String {
    format!("until_ns={until_ns}")
}

/// The end of the window, from the hint of a window entry.
#[must_use]
pub fn window_end_of(hint: &str) -> Option<i64> {
    hint.strip_prefix("until_ns=")?.parse().ok()
}

/// What a scan did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogScanReport {
    pub lines_read: usize,
    /// One per data type and source: how many matches.
    pub findings: Vec<Finding>,
}

/// Reads the window since the previous scan, lists every match in the journal and records where the
/// window ended, all in one transaction (a failure leaves nothing: the retry reads the same window).
///
/// # Errors
///
/// The log store's reason, or the journal's error.
pub async fn run_log_scan(
    store: &dyn ComplianceStore,
    source: &dyn LogSource,
    now_ns: i64,
    lookback_seconds: i64,
    max_lines: usize,
) -> Result<LogScanReport, StoreError> {
    let catch_up_floor = now_ns - MAX_CATCH_UP_SECONDS * 1_000_000_000;
    let from_ns = match store.last_log_scan_end().await? {
        Some(end) => end.max(catch_up_floor),
        None => now_ns - lookback_seconds * 1_000_000_000,
    };
    let lines = source
        .lines(from_ns, now_ns, max_lines)
        .await
        .map_err(StoreError)?;
    // A full read stops at its last line: the next scan goes on from there.
    let until_ns = if lines.len() >= max_lines {
        lines.last().map_or(now_ns, |l| l.timestamp_ns + 1)
    } else {
        now_ns
    };
    let mut entries = Vec::new();
    let mut counts: BTreeMap<(String, String), i64> = BTreeMap::new();
    for line in &lines {
        for found in scan_line(&line.line) {
            let kind = format!("{KIND_PREFIX}{}", found.pattern);
            *counts
                .entry((kind.clone(), line.source.clone()))
                .or_default() += 1;
            entries.push(JournalEntry {
                kind,
                storage: Storage::Logs,
                location: line.source.clone(),
                action: Action::Detected,
                rows: Some(1),
                masked_excerpt: Some(found.masked_line),
                cause_hint: Some(finding_hint(line.timestamp_ns, &found.pattern)),
                user_id: None,
            });
        }
    }
    entries.push(JournalEntry {
        kind: WINDOW_KIND.to_owned(),
        storage: Storage::Logs,
        location: "cockpit".to_owned(),
        action: Action::Detected,
        rows: i64::try_from(lines.len()).ok(),
        masked_excerpt: None,
        cause_hint: Some(window_hint(until_ns)),
        user_id: None,
    });
    store.journal_all(&entries).await?;
    let findings: Vec<Finding> = counts
        .into_iter()
        .map(|((kind, location), rows)| Finding {
            kind,
            location,
            rows,
            detail: "to review: broad pattern in a stored log line".to_owned(),
        })
        .collect();
    tracing::info!(
        lines = lines.len(),
        findings = entries.len() - 1,
        "stored log scan done"
    );
    Ok(LogScanReport {
        lines_read: lines.len(),
        findings,
    })
}

/// Current time in nanoseconds since the epoch.
#[must_use]
pub fn now_ns() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_nanos()).ok())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::tests::FakeStore;
    use std::sync::Mutex;

    struct FixedSource {
        lines: Vec<LogLine>,
        asked: Mutex<Vec<(i64, i64)>>,
    }

    impl FixedSource {
        fn new(lines: Vec<LogLine>) -> Self {
            Self {
                lines,
                asked: Mutex::new(vec![]),
            }
        }
    }

    #[async_trait]
    impl LogSource for FixedSource {
        async fn lines(&self, from: i64, to: i64, max: usize) -> Result<Vec<LogLine>, String> {
            self.asked.lock().unwrap().push((from, to));
            Ok(self
                .lines
                .iter()
                .filter(|l| l.timestamp_ns >= from && l.timestamp_ns <= to)
                .take(max)
                .cloned()
                .collect())
        }
    }

    fn line(ts: i64, source: &str, text: &str) -> LogLine {
        LogLine {
            timestamp_ns: ts,
            source: source.to_owned(),
            line: text.to_owned(),
        }
    }

    const NOW: i64 = 1_800_000_000_000_000_000;

    #[test]
    fn every_broad_pattern_finds_its_data_and_not_the_placeholders() {
        let cases = [
            ("email", "created jane.doe+x@mairie.example for 12"),
            ("phone", "call +33 6 12 34 56 78 now"),
            ("phone", "tel 06.12.34.56.78"),
            ("iban", "iban FR76 3000 6000 0112 3456 7890 189"),
            ("social_security_number", "nir 2 84 12 75 123 456 78"),
            ("jwt", "token eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiIxIn0.c2ln"),
            ("bearer_token", "Authorization: Bearer abcdefgh12345678"),
            (
                "password_hash",
                "hash $argon2id$v=19$m=19456,t=2,p=1$abc$def",
            ),
            ("secret_assignment", "login password=hunter2secret ok"),
            ("person_field", r#"{"first_name":"Jeanne"}"#),
        ];
        for (pattern, text) in cases {
            let found: Vec<_> = scan_line(text).into_iter().map(|m| m.pattern).collect();
            assert!(
                found.contains(&pattern.to_owned()),
                "{pattern} in {text}: {found:?}"
            );
        }
        for clean in [
            "login by <email> phone <phone> token <jwt> ip 10.1.2.3",
            "Bearer <token> and password=<hash>",
            "GET /api/v1/user/me 200 12ms",
            r#"{"first_name":"<email>"}"#,
        ] {
            assert!(scan_line(clean).is_empty(), "false positive on {clean}");
        }
    }

    #[test]
    fn the_masked_line_never_holds_the_value() {
        let text = "user jane.doe@mairie.example phone 06 12 34 56 78 password=hunter2secret";
        let found = scan_line(text);
        assert!(!found.is_empty());
        for m in &found {
            for value in ["jane.doe", "mairie.example", "12 34 56 78", "hunter2secret"] {
                assert!(
                    !m.masked_line.contains(value),
                    "{value} left in {}",
                    m.masked_line
                );
            }
            assert!(
                scan_line(&m.masked_line).is_empty(),
                "masked line still matches"
            );
        }
    }

    #[test]
    fn a_long_line_is_cut() {
        let text = format!("jane@mairie.example {}", "x".repeat(2000));
        assert_eq!(scan_line(&text)[0].masked_line.chars().count(), 300);
    }

    #[test]
    fn times_are_formatted_as_rfc3339() {
        assert_eq!(format_time(0), "1970-01-01T00:00:00.000000000Z");
        assert_eq!(
            format_time(1_766_052_000_123_456_789),
            "2025-12-18T10:00:00.123456789Z"
        );
        assert_eq!(
            format_time(1_709_164_800_000_000_000),
            "2024-02-29T00:00:00.000000000Z"
        );
        assert_eq!(
            log_time_of(&finding_hint(0, "email")),
            Some("1970-01-01T00:00:00.000000000Z")
        );
        assert_eq!(window_end_of(&window_hint(42)), Some(42));
    }

    #[actix_web::test]
    async fn an_injected_personal_datum_is_listed_masked_and_nothing_else_is_written() {
        let store = FakeStore::default();
        let source = FixedSource::new(vec![
            line(
                NOW - 100,
                "mairie360-dev/api-x/api",
                "clean line 10.0.0.1 GET /health",
            ),
            line(
                NOW - 50,
                "mairie360-dev/api-x/api",
                "created jane.doe@mairie.example",
            ),
        ]);
        let report = run_log_scan(&store, &source, NOW, 3600, 1000)
            .await
            .unwrap();
        assert_eq!(report.lines_read, 2);
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.findings[0].kind, "log_email");
        assert_eq!(report.findings[0].location, "mairie360-dev/api-x/api");
        let journal = store.journal.lock().unwrap();
        let finding = journal.iter().find(|e| e.kind == "log_email").unwrap();
        assert_eq!(finding.storage, Storage::Logs);
        assert_eq!(finding.action, Action::Detected);
        assert_eq!(finding.masked_excerpt.as_deref(), Some("created <email>"));
        assert!(log_time_of(finding.cause_hint.as_deref().unwrap()).is_some());
        assert!(
            !format!("{journal:?}").contains("jane.doe"),
            "the journal never holds the value"
        );
        // The findings and the end of the window: nothing erased, nothing masked in place.
        assert_eq!(journal.len(), 2);
        assert!(journal.iter().all(|e| e.action == Action::Detected));
    }

    #[actix_web::test]
    async fn the_next_scan_goes_on_where_the_previous_one_ended() {
        let store = FakeStore::default();
        let source = FixedSource::new(vec![line(NOW - 50, "s", "jane@mairie.example")]);
        run_log_scan(&store, &source, NOW, 3600, 1000)
            .await
            .unwrap();
        let later = NOW + 1_000;
        run_log_scan(&store, &source, later, 3600, 1000)
            .await
            .unwrap();
        let asked = source.asked.lock().unwrap();
        assert_eq!(asked[0].0, NOW - 3600 * 1_000_000_000);
        assert_eq!(
            asked[1],
            (NOW, later),
            "the second window starts at the end of the first"
        );
        let listed = store
            .journal
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.kind == "log_email")
            .count();
        assert_eq!(listed, 1, "a line is listed once");
    }

    #[actix_web::test]
    async fn a_full_read_stops_at_its_last_line() {
        let store = FakeStore::default();
        let lines: Vec<LogLine> = (1..=5).map(|i| line(NOW - 1_000 + i, "s", "ok")).collect();
        let source = FixedSource::new(lines);
        run_log_scan(&store, &source, NOW, 3600, 3).await.unwrap();
        run_log_scan(&store, &source, NOW, 3600, 3).await.unwrap();
        let asked = source.asked.lock().unwrap();
        assert_eq!(
            asked[1].0,
            NOW - 1_000 + 3 + 1,
            "the second read starts after line 3"
        );
    }

    #[actix_web::test]
    async fn a_scan_that_did_not_run_for_weeks_only_catches_up_on_a_week() {
        let store = FakeStore::default();
        let old = NOW - 40 * 24 * 3600 * 1_000_000_000;
        store.journal.lock().unwrap().push(JournalEntry {
            kind: WINDOW_KIND.into(),
            storage: Storage::Logs,
            location: "cockpit".into(),
            action: Action::Detected,
            rows: Some(0),
            masked_excerpt: None,
            cause_hint: Some(window_hint(old)),
            user_id: None,
        });
        let source = FixedSource::new(vec![]);
        run_log_scan(&store, &source, NOW, 3600, 10).await.unwrap();
        assert_eq!(
            source.asked.lock().unwrap()[0].0,
            NOW - 7 * 24 * 3600 * 1_000_000_000
        );
    }

    #[actix_web::test]
    async fn a_failed_journal_write_leaves_nothing_and_the_window_unmoved() {
        let store = FakeStore {
            fail_journal_at: Some(0),
            ..FakeStore::default()
        };
        let source = FixedSource::new(vec![line(NOW - 5, "s", "jane@mairie.example")]);
        assert!(run_log_scan(&store, &source, NOW, 3600, 10).await.is_err());
        assert!(store.journal.lock().unwrap().is_empty());
    }

    #[actix_web::test]
    async fn the_loki_source_reads_with_get_only_and_pages() {
        use wiremock::matchers::{header, method, path, query_param};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        let body = |values: &[(&str, &str)]| {
            serde_json::json!({"status": "success", "data": {"resultType": "streams", "result": [{
                "stream": {"k8s_namespace_name": "dev", "k8s_pod_name": "api-1", "k8s_container_name": "api"},
                "values": values.iter().map(|(t, l)| serde_json::json!([t, l])).collect::<Vec<_>>()
            }]}})
        };
        Mock::given(method("GET"))
            .and(path("/loki/api/v1/query_range"))
            .and(header("X-Token", "read-token"))
            .and(query_param("start", "100"))
            .respond_with(ResponseTemplate::new(200).set_body_json(body(&[
                ("100", "first jane@mairie.example"),
                ("101", "second"),
            ])))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/loki/api/v1/query_range"))
            .and(query_param("start", "102"))
            .respond_with(ResponseTemplate::new(200).set_body_json(body(&[("102", "third")])))
            .expect(1)
            .mount(&server)
            .await;
        // A page of 2 lines is full at limit 2: the source asks for the next one.
        let source =
            LokiLogSource::new(&server.uri(), "read-token", r#"{k8s_namespace_name=~".+"}"#)
                .with_page_lines(2);
        let lines = source.lines(100, 200, 3).await.unwrap();
        assert_eq!(lines.len(), 3, "{lines:?}");
        assert_eq!(lines[0].source, "dev/api-1/api");
        assert!(lines
            .windows(2)
            .all(|w| w[0].timestamp_ns <= w[1].timestamp_ns));
        let requests = server.received_requests().await.unwrap();
        assert!(
            requests.iter().all(|r| r.method.as_str() == "GET"),
            "the log store is only read"
        );
    }

    #[actix_web::test]
    async fn the_loki_errors_never_carry_a_line() {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(401).set_body_string("jane@mairie.example"))
            .mount(&server)
            .await;
        let source = LokiLogSource::new(&server.uri(), "t", "{a=~\".+\"}");
        let error = source.lines(0, 10, 5).await.unwrap_err();
        assert_eq!(error, "log store answered 401");
    }

    #[test]
    fn the_source_needs_its_url_and_its_token() {
        let none = |_: &str| None;
        assert!(LokiLogSource::from_env(&none).is_none());
        let url_only = |n: &str| (n == "COCKPIT_LOGS_URL").then(|| "https://x".to_owned());
        assert!(LokiLogSource::from_env(&url_only).is_none());
        let both = |n: &str| match n {
            "COCKPIT_LOGS_URL" => Some("https://x/".to_owned()),
            "COCKPIT_LOGS_TOKEN" => Some("t".to_owned()),
            _ => None,
        };
        assert!(LokiLogSource::from_env(&both).is_some());
    }

    #[test]
    fn the_patterns_are_named_as_journal_kinds() {
        let valid = regex::Regex::new("^[a-z][a-z0-9_]*$").unwrap();
        for name in pattern_names() {
            assert!(valid.is_match(name) && format!("{KIND_PREFIX}{name}").len() <= 64);
        }
    }
}
