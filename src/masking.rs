//! Masking patterns of the logs (MAIR-498): `masking-patterns.yaml`, compiled in, served to the
//! OpenTelemetry Collector of the instance (`GET /api/v1/masking-patterns`) which replaces the
//! matches before storage. `mask` applies the same patterns here (journal excerpts, tests).

use regex::Regex;
use serde::{Deserialize, Serialize};
use std::sync::LazyLock;
use utoipa::ToSchema;

const SOURCE: &str = include_str!("../masking-patterns.yaml");

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct MaskingPattern {
    pub name: String,
    /// RE2 syntax (the collector's).
    pub regex: String,
    pub replacement: String,
}

#[derive(Deserialize)]
struct Patterns {
    version: u32,
    patterns: Vec<MaskingPattern>,
}

/// The patterns of `masking-patterns.yaml`.
pub static PATTERNS: LazyLock<Vec<MaskingPattern>> = LazyLock::new(|| {
    let file: Patterns = yaml_serde::from_str(SOURCE).expect("masking-patterns.yaml is valid");
    assert_eq!(file.version, 1, "masking-patterns.yaml version");
    file.patterns
});

static COMPILED: LazyLock<Vec<(Regex, String)>> = LazyLock::new(|| {
    PATTERNS
        .iter()
        .map(|p| {
            (
                Regex::new(&p.regex).expect("valid masking pattern"),
                p.replacement.clone(),
            )
        })
        .collect()
});

/// `text` with every match of the patterns replaced.
#[must_use]
pub fn mask(text: &str) -> String {
    COMPILED
        .iter()
        .fold(text.to_owned(), |acc, (regex, replacement)| {
            regex.replace_all(&acc, replacement.as_str()).into_owned()
        })
}

#[cfg(test)]
mod tests {
    use super::{mask, PATTERNS};
    use proptest::prelude::*;

    #[test]
    fn every_pattern_compiles_and_masks_its_kind() {
        assert!(PATTERNS.len() >= 5);
        let line = "login failed for Jane.Doe@mairie.fr from 10.0.0.4 phone 06 12 34 56 78 \
                    token Bearer abcdefghijklmnopqrstuv jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln \
                    hash $argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA";
        let masked = mask(line);
        assert_eq!(
            masked,
            "login failed for <email> from 10.0.0.4 phone <phone> token Bearer <token> jwt <jwt> hash <hash>",
            "the IP address is kept for security by decision"
        );
        assert_eq!(mask("+33 6 12 34 56 78"), "<phone>");
    }

    #[test]
    fn phones_and_emails_of_every_shape_are_masked() {
        let cases = [
            ("+262 692 12 34 56", "<phone>"),
            ("0262 12 34 56", "<phone>"),
            ("0033 6 12 34 56 78", "<phone>"),
            ("+33 (0)6 12 34 56 78", "<phone>"),
            ("+33612345678", "<phone>"),
            ("06.12.34.56.78", "<phone>"),
            ("jean.dupont@saint-andré.re", "<email>"),
            ("élodie.hoarau@mairie.re", "<email>"),
            ("Jean.Dupont＠mairie.fr", "<email>"),
            ("Jane.Doe@mairie.fr", "<email>"),
            ("call +262 692 12 34 56 now", "call <phone> now"),
            // A ten-digit identifier that is not a phone number is kept.
            ("order 1234567890 shipped", "order 1234567890 shipped"),
        ];
        for (input, expected) in cases {
            assert_eq!(mask(input), expected, "input: {input}");
        }
    }

    proptest! {
        #[test]
        fn no_digit_of_an_international_number_survives(
            prefix in prop::sample::select(vec!["+33", "0033", "+262", "+33 (0)"]),
            first in 1u8..=9,
            rest in prop::collection::vec(0u8..=9, 8),
        ) {
            let digits: String = rest.iter().map(|d| d.to_string()).collect();
            let masked = mask(&format!("{prefix} {first}{digits}"));
            prop_assert_eq!(masked, "<phone>");
        }
    }
}
