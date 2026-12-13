// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 vertexclique
// Licensed under the Business Source License 1.1.
// Change Date: 10 years after this version's release. Change License: Apache-2.0.

//! Full end-to-end: the REAL `burn install` binary installs an npm
//! dependency declared in `afb.toml [npm]`, from a MOCK npm registry -
//! NO `npm` toolchain, NO process spawn, NO real network.
//!
//! Proves the whole glue: `burn install` reads `[npm]`, the native client
//! fetches the packument + tarball, integrity-checks, extracts, and writes
//! the package into the npm cache that the runtime linker reads from.

#![cfg(feature = "bin")]

use afterburner_mock_http::prelude::*;
use flate2::write::GzEncoder;
use sha1::{Digest, Sha1};
use std::io::Write;
use std::process::Command;

const BURN: &str = env!("CARGO_BIN_EXE_burn");

fn make_tarball(files: &[(&str, &[u8])]) -> (Vec<u8>, String) {
    let mut tar_buf = Vec::new();
    {
        let mut b = tar::Builder::new(&mut tar_buf);
        for (rel, body) in files {
            let mut h = tar::Header::new_gnu();
            h.set_size(body.len() as u64);
            h.set_mode(0o644);
            h.set_cksum();
            b.append_data(&mut h, format!("package/{rel}"), &body[..])
                .unwrap();
        }
        b.finish().unwrap();
    }
    let mut gz = Vec::new();
    let mut e = GzEncoder::new(&mut gz, flate2::Compression::default());
    e.write_all(&tar_buf).unwrap();
    e.finish().unwrap();
    let sha: String = Sha1::digest(&gz)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect();
    (gz, sha)
}

#[test]
fn burn_install_fetches_npm_dep_from_afb_toml() {
    let server = MockServer::start();

    let (tar, sha) = make_tarball(&[
        (
            "package.json",
            br#"{"name":"leftpad","version":"1.3.0","main":"index.js"}"#,
        ),
        (
            "index.js",
            b"module.exports = (s, n) => String(s).padStart(n, '0');",
        ),
    ]);
    let tarball_url = server.url("/leftpad/-/leftpad-1.3.0.tgz");
    server.mock(|when, then| {
        when.method(GET).path("/leftpad");
        then.status(200).json_body(serde_json::json!({
            "name": "leftpad",
            "versions": { "1.3.0": {
                "name": "leftpad", "version": "1.3.0",
                "dist": { "tarball": tarball_url, "shasum": sha }
            }}
        }));
    });
    server.mock(|when, then| {
        when.method(GET).path("/leftpad/-/leftpad-1.3.0.tgz");
        then.status(200).body(tar);
    });

    // Scaffold a package and declare the npm dep.
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("app");
    let init = Command::new(BURN)
        .env("BURN_QUIET", "1")
        .args([
            "init",
            dir.to_str().unwrap(),
            "--name",
            "app",
            "--namespace",
            "nyquist",
        ])
        .output()
        .unwrap();
    assert!(
        init.status.success(),
        "init: {}",
        String::from_utf8_lossy(&init.stderr)
    );

    let afb_toml = dir.join("afb.toml");
    let mut t = std::fs::read_to_string(&afb_toml).unwrap();
    t.push_str("\n[npm]\nleftpad = \"^1.0.0\"\n");
    std::fs::write(&afb_toml, t).unwrap();

    // Isolate the cache so the test is hermetic, and point the installer
    // at the mock registry.
    let cache = tmp.path().join("cache");
    let out = Command::new(BURN)
        .env("BURN_QUIET", "1")
        .env("BURN_NPM_REGISTRY", server.base_url())
        .env("XDG_CACHE_HOME", &cache)
        .current_dir(&dir)
        .args(["install"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "burn install failed: {}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    // The package landed in the npm cache, extracted (no `package/` prefix),
    // and is byte-correct.
    let pkg_dir = cache.join("burn/npm/leftpad@1.3.0");
    assert!(
        pkg_dir.join(".burn-complete").exists(),
        "cache marker present"
    );
    let idx = std::fs::read_to_string(pkg_dir.join("index.js")).unwrap();
    assert!(idx.contains("padStart"), "extracted index.js: {idx}");
    assert!(pkg_dir.join("package.json").exists());
}

#[test]
fn burn_install_rejects_npm_native_addon() {
    let server = MockServer::start();
    let (tar, sha) = make_tarball(&[
        ("package.json", br#"{"name":"bcrypt","version":"5.1.0"}"#),
        ("index.js", b"module.exports = 1;"),
        ("build/Release/bcrypt.node", b"\0\0native"),
    ]);
    let url = server.url("/bcrypt/-/bcrypt-5.1.0.tgz");
    server.mock(|when, then| {
        when.method(GET).path("/bcrypt");
        then.status(200).json_body(serde_json::json!({
            "name": "bcrypt",
            "versions": { "5.1.0": { "name":"bcrypt","version":"5.1.0",
                "dist": { "tarball": url, "shasum": sha } } }
        }));
    });
    server.mock(|when, then| {
        when.method(GET).path("/bcrypt/-/bcrypt-5.1.0.tgz");
        then.status(200).body(tar);
    });

    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("app");
    assert!(
        Command::new(BURN)
            .env("BURN_QUIET", "1")
            .args([
                "init",
                dir.to_str().unwrap(),
                "--name",
                "app",
                "--namespace",
                "nyquist"
            ])
            .output()
            .unwrap()
            .status
            .success()
    );
    let afb_toml = dir.join("afb.toml");
    let mut t = std::fs::read_to_string(&afb_toml).unwrap();
    t.push_str("\n[npm]\nbcrypt = \"^5.0.0\"\n");
    std::fs::write(&afb_toml, t).unwrap();

    let cache = tmp.path().join("cache");
    let out = Command::new(BURN)
        .env("BURN_QUIET", "1")
        .env("BURN_NPM_REGISTRY", server.base_url())
        .env("XDG_CACHE_HOME", &cache)
        .current_dir(&dir)
        .args(["install"])
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "install must fail on a native npm addon"
    );
    let msg = String::from_utf8_lossy(&out.stderr);
    assert!(
        msg.to_lowercase().contains("native"),
        "error must name native rejection: {msg}"
    );
}

fn init_app(root: &std::path::Path) -> std::path::PathBuf {
    let dir = root.join("app");
    let init = Command::new(BURN)
        .env("BURN_QUIET", "1")
        .args([
            "init",
            dir.to_str().unwrap(),
            "--name",
            "app",
            "--namespace",
            "nyquist",
        ])
        .output()
        .unwrap();
    assert!(
        init.status.success(),
        "init: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    dir
}

fn set_npm_range(dir: &std::path::Path, range: &str) {
    let afb_toml = dir.join("afb.toml");
    let t = std::fs::read_to_string(&afb_toml).unwrap();
    let base = t.split("\n[npm]").next().unwrap();
    std::fs::write(&afb_toml, format!("{base}\n[npm]\nleftpad = \"{range}\"\n")).unwrap();
}

fn burn_install(
    dir: &std::path::Path,
    registry: &MockServer,
    cache: &std::path::Path,
    extra: &[&str],
) -> std::process::Output {
    Command::new(BURN)
        .env("BURN_QUIET", "1")
        .env("BURN_NPM_REGISTRY", registry.base_url())
        .env("XDG_CACHE_HOME", cache)
        .current_dir(dir)
        .arg("install")
        .args(extra)
        .output()
        .unwrap()
}

fn leftpad_tarball(version: &str, body: &str) -> (Vec<u8>, String) {
    make_tarball(&[
        (
            "package.json",
            format!(r#"{{"name":"leftpad","version":"{version}","main":"index.js"}}"#).as_bytes(),
        ),
        ("index.js", body.as_bytes()),
    ])
}

/// A mock registry serving `leftpad` at each `(version, tarball, shasum)`.
fn leftpad_registry(releases: &[(&str, Vec<u8>, String)]) -> MockServer {
    let server = MockServer::start();
    let versions: serde_json::Map<String, serde_json::Value> = releases
        .iter()
        .map(|(v, _, sha)| {
            let url = server.url(format!("/leftpad/-/leftpad-{v}.tgz"));
            (
                (*v).to_string(),
                serde_json::json!({
                    "name": "leftpad", "version": v,
                    "dist": { "tarball": url, "shasum": sha }
                }),
            )
        })
        .collect();
    server.mock(|when, then| {
        when.method(GET).path("/leftpad");
        then.status(200)
            .json_body(serde_json::json!({ "name": "leftpad", "versions": versions }));
    });
    for (v, tar, _) in releases {
        server.mock(|when, then| {
            when.method(GET).path(format!("/leftpad/-/leftpad-{v}.tgz"));
            then.status(200).body(tar.clone());
        });
    }
    server
}

fn stderr_of(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn burn_install_locked_installs_the_pinned_npm_version() {
    let (tar_a, sha_a) = leftpad_tarball("1.3.0", "module.exports = 'a';");
    let (tar_b, sha_b) = leftpad_tarball("1.3.1", "module.exports = 'b';");
    let reg_a = leftpad_registry(&[("1.3.0", tar_a.clone(), sha_a.clone())]);
    let reg_b = leftpad_registry(&[("1.3.0", tar_a, sha_a), ("1.3.1", tar_b, sha_b)]);

    let tmp = tempfile::tempdir().unwrap();
    let dir = init_app(tmp.path());
    set_npm_range(&dir, "^1.0.0");
    let first = burn_install(&dir, &reg_a, &tmp.path().join("cache-a"), &[]);
    assert!(first.status.success(), "install: {}", stderr_of(&first));
    let lock = std::fs::read(dir.join("burn.lock")).unwrap();

    // Control: without --locked the same registry state resolves 1.3.1.
    let control_cache = tmp.path().join("cache-control");
    let control = burn_install(&dir, &reg_b, &control_cache, &[]);
    assert!(control.status.success(), "control: {}", stderr_of(&control));
    assert!(control_cache.join("burn/npm/leftpad@1.3.1").exists());
    std::fs::write(dir.join("burn.lock"), &lock).unwrap();
    std::fs::remove_dir_all(dir.join("node_modules")).unwrap();

    let cache = tmp.path().join("cache-locked");
    let out = burn_install(&dir, &reg_b, &cache, &["--locked"]);
    assert!(out.status.success(), "locked: {}", stderr_of(&out));

    let pkg_json = std::fs::read_to_string(dir.join("node_modules/leftpad/package.json")).unwrap();
    assert!(pkg_json.contains(r#""version":"1.3.0""#), "{pkg_json}");
    assert!(cache.join("burn/npm/leftpad@1.3.0").exists());
    assert!(!cache.join("burn/npm/leftpad@1.3.1").exists());
    assert_eq!(std::fs::read(dir.join("burn.lock")).unwrap(), lock);
}

#[test]
fn burn_install_locked_rejects_a_download_that_differs_from_the_lock() {
    let (tar_a, sha_a) = leftpad_tarball("1.3.0", "module.exports = 'a';");
    let (tar_b, sha_b) = leftpad_tarball("1.3.0", "module.exports = 'tampered';");
    let reg_a = leftpad_registry(&[("1.3.0", tar_a, sha_a)]);
    let reg_b = leftpad_registry(&[("1.3.0", tar_b, sha_b)]);

    let tmp = tempfile::tempdir().unwrap();
    let dir = init_app(tmp.path());
    set_npm_range(&dir, "^1.0.0");
    let first = burn_install(&dir, &reg_a, &tmp.path().join("cache-a"), &[]);
    assert!(first.status.success(), "install: {}", stderr_of(&first));
    std::fs::remove_dir_all(dir.join("node_modules")).unwrap();

    let out = burn_install(&dir, &reg_b, &tmp.path().join("cache-b"), &["--locked"]);
    assert!(!out.status.success(), "locked install must reject the swap");
    assert!(
        stderr_of(&out).contains("integrity check failed"),
        "{}",
        stderr_of(&out)
    );
    assert!(!dir.join("node_modules/leftpad").exists());
}

#[test]
fn burn_install_locked_rejects_a_lock_that_no_longer_matches_the_manifest() {
    let (tar_a, sha_a) = leftpad_tarball("1.3.0", "module.exports = 'a';");
    let (tar_2, sha_2) = leftpad_tarball("2.0.0", "module.exports = 'two';");
    let reg_a = leftpad_registry(&[("1.3.0", tar_a.clone(), sha_a.clone())]);
    let reg_b = leftpad_registry(&[("1.3.0", tar_a, sha_a), ("2.0.0", tar_2, sha_2)]);

    let tmp = tempfile::tempdir().unwrap();
    let dir = init_app(tmp.path());
    set_npm_range(&dir, "^1.0.0");
    let first = burn_install(&dir, &reg_a, &tmp.path().join("cache-a"), &[]);
    assert!(first.status.success(), "install: {}", stderr_of(&first));
    let lock = std::fs::read(dir.join("burn.lock")).unwrap();

    set_npm_range(&dir, "^2.0.0");
    let out = burn_install(&dir, &reg_b, &tmp.path().join("cache-b"), &["--locked"]);
    assert!(!out.status.success(), "stale lock must fail");
    assert!(
        stderr_of(&out).contains("pins no version"),
        "{}",
        stderr_of(&out)
    );
    assert_eq!(std::fs::read(dir.join("burn.lock")).unwrap(), lock);
}
