//! Scan of the long-lived Redis keys (MAIR-498): every key expires (MAIR-499), so only the keys
//! without TTL or with a TTL above `REDIS_LONG_TTL_SECONDS` (30 days by default) are reported, by
//! prefix (the part before the first `:`) and count. Never the key itself: it may carry an id or
//! an e-mail.

use crate::store::{Action, ComplianceStore, Finding, JournalEntry, Storage, StoreError};
use async_trait::async_trait;
use std::collections::BTreeMap;

/// Default threshold of a long TTL.
pub const DEFAULT_LONG_TTL_SECONDS: i64 = 30 * 24 * 3600;

// async_trait marks the boxed futures `#[must_use]` again.
#[allow(clippy::double_must_use)]
#[async_trait]
pub trait KeySpace: Send + Sync {
    /// Calls `visit` with every key and its TTL in seconds (`-1`: no expiry), batch by batch: the
    /// key space is never held in memory as a whole.
    ///
    /// # Errors
    ///
    /// A short reason, never a key.
    async fn visit_ttls(
        &self,
        visit: &mut (dyn for<'k> FnMut(&'k str, i64) + Send),
    ) -> Result<(), String>;
}

/// Keys asked per `SCAN` call, and so TTLs read per pipeline.
const SCAN_BATCH: usize = 1000;

/// The instance's Redis (`REDIS_SCAN_URL`: a Redis user allowed to `SCAN` and read TTLs).
pub struct RedisKeySpace {
    url: String,
}

impl RedisKeySpace {
    #[must_use]
    pub fn from_env(var: &dyn Fn(&str) -> Option<String>) -> Option<Self> {
        var("REDIS_SCAN_URL").map(|url| Self { url })
    }
}

#[async_trait]
impl KeySpace for RedisKeySpace {
    async fn visit_ttls(
        &self,
        visit: &mut (dyn for<'k> FnMut(&'k str, i64) + Send),
    ) -> Result<(), String> {
        let client =
            redis::Client::open(self.url.as_str()).map_err(|_| "invalid Redis URL".to_owned())?;
        let mut connection = client
            .get_multiplexed_async_connection()
            .await
            .map_err(|_| "Redis unreachable".to_owned())?;
        let mut cursor: u64 = 0;
        loop {
            let (next, batch): (u64, Vec<String>) = redis::cmd("SCAN")
                .arg(cursor)
                .arg("COUNT")
                .arg(SCAN_BATCH)
                .query_async(&mut connection)
                .await
                .map_err(|_| "Redis SCAN failed".to_owned())?;
            if !batch.is_empty() {
                // One round trip for the TTLs of the whole batch, not one per key.
                let mut pipeline = redis::pipe();
                for key in &batch {
                    pipeline.cmd("TTL").arg(key);
                }
                let ttls: Vec<i64> = pipeline
                    .query_async(&mut connection)
                    .await
                    .map_err(|_| "Redis TTL failed".to_owned())?;
                for (key, ttl) in batch.iter().zip(ttls) {
                    visit(key, ttl);
                }
            }
            if next == 0 {
                return Ok(());
            }
            cursor = next;
        }
    }
}

fn prefix(key: &str) -> &str {
    key.split(':').next().unwrap_or(key)
}

/// Counts the keys without TTL or with a TTL above `long_ttl`, by prefix, and journals them.
///
/// # Errors
///
/// The key space's reason as a store error, or the journal's error.
pub async fn run_redis_scan(
    store: &dyn ComplianceStore,
    keys: &dyn KeySpace,
    long_ttl: i64,
) -> Result<Vec<Finding>, StoreError> {
    // Only the counts per prefix are kept, never the keys.
    let mut counts: BTreeMap<(&'static str, String), i64> = BTreeMap::new();
    keys.visit_ttls(&mut |key, ttl| {
        let kind = match ttl {
            -1 => "redis_no_ttl",
            ttl if ttl > long_ttl => "redis_long_ttl",
            _ => return,
        };
        *counts.entry((kind, prefix(key).to_owned())).or_default() += 1;
    })
    .await
    .map_err(StoreError)?;
    let mut findings = Vec::new();
    for ((kind, location), rows) in counts {
        let finding = Finding {
            kind: kind.to_owned(),
            location,
            rows,
            detail: if kind == "redis_no_ttl" {
                "keys without expiry".to_owned()
            } else {
                format!("TTL above {long_ttl} s")
            },
        };
        let mut entry = JournalEntry::finding(&finding);
        entry.storage = Storage::Redis;
        entry.action = Action::Detected;
        store.journal(&entry).await?;
        findings.push(finding);
    }
    Ok(findings)
}

#[cfg(test)]
mod tests {
    use super::{run_redis_scan, KeySpace, RedisKeySpace, SCAN_BATCH};
    use crate::scan::tests::FakeStore;
    use crate::store::Storage;
    use async_trait::async_trait;

    struct Keys(Vec<(String, i64)>);

    #[async_trait]
    impl KeySpace for Keys {
        async fn visit_ttls(
            &self,
            visit: &mut (dyn for<'k> FnMut(&'k str, i64) + Send),
        ) -> Result<(), String> {
            for (key, ttl) in &self.0 {
                visit(key, *ttl);
            }
            Ok(())
        }
    }

    #[actix_web::test]
    async fn only_keys_without_or_with_a_long_ttl_are_reported_by_prefix() {
        let store = FakeStore::default();
        let keys = Keys(vec![
            ("revoked:9f1c".into(), 3000),
            ("cache:user:jane@example.com".into(), -1),
            ("cache:user:john@example.com".into(), -1),
            ("reset:42".into(), 90 * 24 * 3600),
        ]);
        let findings = run_redis_scan(&store, &keys, 30 * 24 * 3600).await.unwrap();
        let summary: Vec<_> = findings
            .iter()
            .map(|f| (f.kind.as_str(), f.location.as_str(), f.rows))
            .collect();
        assert_eq!(
            summary,
            vec![("redis_long_ttl", "reset", 1), ("redis_no_ttl", "cache", 2)]
        );
        let journal = store.journal.lock().unwrap();
        assert!(journal.iter().all(|e| e.storage == Storage::Redis));
        assert!(
            !format!("{journal:?}").contains("example.com"),
            "never the key itself"
        );
    }

    #[actix_web::test]
    async fn mair_1343_a_real_redis_is_scanned_batch_by_batch_with_the_same_counts() {
        use mairie360_api_lib::test_setup::redis_setup::{get_shared_redis, unique_redis_prefix};

        let redis = get_shared_redis().await;
        let prefix = unique_redis_prefix();
        let client = redis::Client::open(redis.url.as_str()).unwrap();
        let mut connection = client.get_multiplexed_async_connection().await.unwrap();
        // More keys than one SCAN batch: the TTLs of several pipelines are read.
        let without_ttl = SCAN_BATCH + 500;
        let mut writes = redis::pipe();
        for n in 0..without_ttl {
            writes.cmd("SET").arg(format!("{prefix}nottl:{n}")).arg(1);
        }
        for (name, count, ttl) in [("long", 3, 90 * 24 * 3600), ("short", 4, 3600)] {
            for n in 0..count {
                writes
                    .cmd("SET")
                    .arg(format!("{prefix}{name}:{n}"))
                    .arg(1)
                    .arg("EX")
                    .arg(ttl);
            }
        }
        let () = writes.query_async(&mut connection).await.unwrap();

        let keys = RedisKeySpace {
            url: redis.url.clone(),
        };
        let mut seen = 0usize;
        keys.visit_ttls(&mut |key, _| {
            if key.starts_with(&prefix) {
                seen += 1;
            }
        })
        .await
        .unwrap();
        assert_eq!(seen, without_ttl + 7, "every key is visited once");

        let store = FakeStore::default();
        let findings = run_redis_scan(&store, &keys, 30 * 24 * 3600).await.unwrap();
        let mine = |location: &str| {
            findings
                .iter()
                .find(|f| f.location == location)
                .map(|f| (f.kind.clone(), f.rows))
        };
        assert_eq!(
            mine(&format!("{prefix}nottl")),
            Some((
                "redis_no_ttl".to_owned(),
                i64::try_from(without_ttl).unwrap()
            ))
        );
        assert_eq!(
            mine(&format!("{prefix}long")),
            Some(("redis_long_ttl".to_owned(), 3))
        );
        assert_eq!(mine(&format!("{prefix}short")), None);
    }
}
