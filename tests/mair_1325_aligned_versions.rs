//! Compliance_API, which runs the GDPR erasures, stays on the versions of the other APIs:
//! `mairie360_api_lib` 7 and the single jsonwebtoken it exposes (12, RUSTSEC-2026-0620), a Rust
//! 1.100 toolchain in both Dockerfiles, and every mairie360/CICD reference on one release pinned by
//! commit SHA with its tag in a comment. It had stayed on lib 6.0.0, jsonwebtoken 11, Rust 1.99
//! and CICD v5.14.1. The local stack scripts clone mairie360/CICD at the tag of that comment.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read(file: &str) -> String {
    let path = root().join(file);
    fs::read_to_string(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

/// Versions of `package` in a `Cargo.lock`.
fn locked_versions(lock: &str, package: &str) -> Vec<String> {
    let name = format!("name = \"{package}\"");
    let lines: Vec<&str> = lock.lines().collect();
    lines
        .windows(2)
        .filter(|pair| pair[0].trim() == name)
        .filter_map(|pair| pair[1].trim().strip_prefix("version = "))
        .map(|version| version.trim_matches('"').to_owned())
        .collect()
}

fn major(version: &str) -> u64 {
    version
        .split('.')
        .next()
        .and_then(|m| m.parse().ok())
        .unwrap_or_else(|| panic!("not a version: {version}"))
}

#[test]
fn mair_1325_lib_7_and_a_single_jsonwebtoken_12() {
    let lock = read("Cargo.lock");
    let lib = locked_versions(&lock, "mairie360_api_lib");
    assert_eq!(lib.len(), 1, "several mairie360_api_lib: {lib:?}");
    assert!(major(&lib[0]) >= 7, "mairie360_api_lib {} < 7", lib[0]);
    let jwt = locked_versions(&lock, "jsonwebtoken");
    assert_eq!(
        jwt.len(),
        1,
        "Cargo.lock builds several jsonwebtoken: {jwt:?}"
    );
    assert!(major(&jwt[0]) >= 12, "jsonwebtoken {} < 12", jwt[0]);
}

/// `(minor)` of the `rust:1.<minor>-…` image of every `FROM rust:` line.
fn rust_minors(dockerfile: &str) -> Vec<u64> {
    dockerfile
        .lines()
        .filter_map(|line| line.trim().strip_prefix("FROM rust:1."))
        .map(|rest| {
            rest.split(|c: char| !c.is_ascii_digit())
                .next()
                .and_then(|minor| minor.parse().ok())
                .unwrap_or_else(|| panic!("unreadable rust tag: {rest}"))
        })
        .collect()
}

#[test]
fn mair_1325_both_dockerfiles_build_with_rust_1_100() {
    for file in ["Dockerfile", "development.Dockerfile"] {
        let minors = rust_minors(&read(file));
        assert!(!minors.is_empty(), "{file}: no rust image");
        assert!(
            minors.iter().all(|minor| *minor >= 100),
            "{file}: rust 1.{minors:?} is older than the other APIs' 1.100"
        );
    }
    assert_eq!(
        rust_minors("FROM rust:1.99-slim-trixie@sha256:x AS builder"),
        vec![99]
    );
}

fn is_sha(value: &str) -> bool {
    value.len() == 40
        && value
            .chars()
            .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
}

/// Every mairie360/CICD pin of a workflow, as (value, comment) pairs.
fn cicd_pins(text: &str) -> Vec<(String, String)> {
    let split = |rest: &str| {
        let (value, comment) = rest.split_once('#').unwrap_or((rest, ""));
        (
            value.trim().trim_matches('"').to_owned(),
            comment.trim().to_owned(),
        )
    };
    let mut pins = Vec::new();
    for line in text.lines().map(str::trim) {
        if let Some(rest) = line.strip_prefix("uses: mairie360/CICD/") {
            pins.push(split(rest.split_once('@').map_or("", |(_, r)| r)));
        } else if let Some(rest) = line.strip_prefix("cicd_version:") {
            pins.push(split(rest));
        }
    }
    pins
}

/// The release of the comment of every pin, after checking each is a SHA and all are the same.
fn pinned_release() -> String {
    let dir = root().join(".github/workflows");
    let mut seen: Vec<(String, String, String)> = Vec::new();
    for entry in fs::read_dir(&dir).expect("workflows") {
        let path = entry.expect("workflow").path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        for (value, comment) in cicd_pins(&fs::read_to_string(&path).expect("workflow")) {
            assert!(
                is_sha(&value),
                "{name}: mairie360/CICD pinned to `{value}`, not a SHA"
            );
            assert!(
                comment.starts_with('v') && comment.split('.').count() == 3,
                "{name}: the SHA {value} has no `# vX.Y.Z` comment (got `{comment}`)"
            );
            seen.push((name.clone(), value, comment));
        }
    }
    let (_, sha, release) = seen
        .first()
        .cloned()
        .expect("no workflow calls mairie360/CICD");
    for (name, value, comment) in &seen {
        assert!(
            *value == sha && *comment == release,
            "{name}: {value} # {comment}, the other pins are {sha} # {release}"
        );
    }
    release
}

#[test]
fn mair_1325_every_cicd_pin_is_one_release_by_sha() {
    let release = pinned_release();
    let parts: Vec<u64> = release[1..]
        .split('.')
        .map(|p| p.parse().unwrap())
        .collect();
    assert!(
        parts >= vec![5, 16, 1],
        "CICD {release} is older than the other APIs' v5.16.1"
    );
}

#[test]
fn mair_1325_stack_scripts_clone_the_release_of_the_sha_pin() {
    let release = pinned_release();
    for script in ["security_test.sh", "performance_test.sh"] {
        let text = read(script);
        let program = text
            .lines()
            .find_map(|line| {
                let start = line.find("sed -n ")?;
                let rest = &line[start..];
                Some(rest[..rest.find(" .github/workflows/cicd.yml")?].to_owned())
            })
            .unwrap_or_else(|| panic!("{script}: no read of cicd_version"));
        let out = Command::new("sh")
            .arg("-c")
            .arg(format!("{program} .github/workflows/cicd.yml | head -n 1"))
            .current_dir(root())
            .output()
            .expect("run sh");
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).trim(),
            release,
            "{script}: `{program}` does not read the release of the pin"
        );
    }
}
