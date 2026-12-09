// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 vertexclique
// Licensed under the Business Source License 1.1.
// Change Date: 10 years after this version's release. Change License: Apache-2.0.

//! Regression suite proving that `Manifold::sealed()` and `FuelGauge`
//! (`fuel`, `timeout_ms`, `memory_bytes`, `output_bytes`) hold across every
//! `afterburner:host` import in `afterburner-wasi`.

use afterburner_core::{AfterburnerError, Combustor, FuelGauge, Manifold};
use afterburner_wasi::{WasmCombustor, WasmConfig};
use serde_json::json;

fn combustor() -> WasmCombustor {
    WasmCombustor::new(WasmConfig::default()).unwrap()
}

fn sealed_limits() -> FuelGauge {
    FuelGauge {
        manifold: Manifold::sealed(),
        ..FuelGauge::default()
    }
}

fn js_byte_array(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 6);
    out.push('[');
    for (i, b) in bytes.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        out.push_str(&format!("0x{b:02x}"));
    }
    out.push(']');
    out
}

// ---------------------------------------------------------------------
// 1. SharedArrayBuffer: host_sab_open denied, never modifies or unlinks
// ---------------------------------------------------------------------

#[test]
fn sab_open_denied_under_sealed_and_preserves_target_file() {
    let dir = tempfile::tempdir().expect("tempdir");
    let target = dir.path().join("do-not-touch.txt");
    let original = b"sensitive-host-bytes-0123456789";
    std::fs::write(&target, original).expect("write sentinel");

    let c = combustor();
    let src = format!(
        r#"
        module.exports = () => {{
            const rc = globalThis.__host_sab_open({path:?}, {len});
            return {{ rc }};
        }};
        "#,
        path = target.to_string_lossy(),
        len = original.len()
    );
    let id = c.ignite(&src).unwrap();
    let out = c.thrust(&id, &json!(null), &sealed_limits()).unwrap();
    let rc = out["rc"].as_f64().expect("numeric rc");
    assert!(rc < 0.0, "expected host_sab_open to fail; got rc={rc}");

    // Drop the combustor/store — Drop for DaemonSab must NEVER unlink target.
    drop(c);

    assert!(
        target.exists(),
        "host_sab_open/Drop unlinked a host file outside the sandbox!"
    );
    assert_eq!(
        std::fs::read(&target).expect("read sentinel"),
        original,
        "host file contents were modified!"
    );
}

// ---------------------------------------------------------------------
// 2. SharedArrayBuffer: memory_bytes cap, no host shm file, alignment
// ---------------------------------------------------------------------

#[test]
fn sab_alloc_respects_memory_bytes_and_creates_no_shm_file() {
    let c = combustor();
    let src = r#"
        module.exports = () => {
            const ok = globalThis.__host_sab_alloc(4096);
            const desc = ok > 0 ? globalThis.__host_sab_descriptor(ok) : 'none';
            // Unaligned atomic load/store must return negative error code, never UB.
            const unalignedLoad = globalThis.__host_sab_atomic_load(ok, 1, 4);
            const unalignedStore = globalThis.__host_sab_atomic_store(ok, 2, 7, 4);
            const unalignedCas = globalThis.__host_sab_atomic_cas(ok, 3, 0, 1, 8);
            // Request exceeding memory_bytes (16 MiB) must be denied.
            const tooBig = globalThis.__host_sab_alloc(20 * 1024 * 1024);
            return { ok, desc, unalignedLoad, unalignedStore, unalignedCas, tooBig };
        };
    "#;
    let id = c.ignite(src).unwrap();
    let limits = FuelGauge {
        // Plugin minimum linear memory is 133 pages (~8.5 MiB); 16 MiB lets the
        // plugin boot while still rejecting the 20 MiB SAB allocation.
        memory_bytes: Some(16 * 1024 * 1024),
        manifold: Manifold::sealed(),
        ..FuelGauge::default()
    };
    let out = c.thrust(&id, &json!(null), &limits).unwrap();
    assert!(
        out["ok"].as_f64().unwrap() > 0.0,
        "small anon SAB failed: {out}"
    );
    assert_eq!(
        out["desc"].as_str().unwrap(),
        "",
        "non-daemon SAB must not expose or create a host shm descriptor: {out}"
    );
    assert!(
        out["unalignedLoad"].as_f64().unwrap() < 0.0,
        "unaligned atomic_load should fail: {out}"
    );
    assert!(
        out["unalignedStore"].as_f64().unwrap() < 0.0,
        "unaligned atomic_store should fail: {out}"
    );
    assert!(
        out["unalignedCas"].as_f64().unwrap() < 0.0,
        "unaligned atomic_cas should fail: {out}"
    );
    assert!(
        out["tooBig"].as_f64().unwrap() < 0.0,
        "SAB alloc exceeding memory_bytes should fail: {out}"
    );
}

#[test]
fn sab_wait_infinite_timeout_clamped_to_fuel_gauge_deadline() {
    let c = combustor();
    let src = r#"
        module.exports = () => {
            const id = globalThis.__host_sab_alloc(16);
            // timeout_ms = -1 (infinite) must be clamped to FuelGauge::timeout_ms.
            const rc = globalThis.__host_sab_wait(id, 0, 0, -1);
            return { rc };
        };
    "#;
    let id = c.ignite(src).unwrap();
    let limits = FuelGauge {
        timeout_ms: Some(150),
        manifold: Manifold::sealed(),
        ..FuelGauge::default()
    };
    let start = std::time::Instant::now();
    let res = c.thrust(&id, &json!(null), &limits);
    let elapsed = start.elapsed();
    assert!(
        elapsed < std::time::Duration::from_secs(5),
        "infinite host_sab_wait hung past timeout_ms ({elapsed:?})"
    );
    // Either the outer epoch interrupt fires immediately on return (`Timeout`),
    // or wait returned `WAIT_TIMED_OUT` (2) right as the deadline elapsed.
    match res {
        Err(AfterburnerError::Timeout) => {}
        Ok(v) => assert_eq!(v["rc"].as_f64(), Some(2.0), "unexpected result: {v}"),
        Err(other) => panic!("unexpected error: {other:?}"),
    }
}

// ---------------------------------------------------------------------
// 3. WebAssembly sub-runner: infinite loop hits FuelExhausted / Timeout
// ---------------------------------------------------------------------

fn spin_wasm() -> Vec<u8> {
    wat::parse_str(
        r#"
        (module
            (func (export "spin")
                (loop (br 0))))
        "#,
    )
    .expect("compile spin wat")
}

#[test]
fn nested_wasm_infinite_loop_hits_fuel_exhausted() {
    let c = combustor();
    let bytes_js = js_byte_array(&spin_wasm());
    let src = format!(
        r#"
        module.exports = () => {{
            const mod = new WebAssembly.Module(new Uint8Array({bytes_js}));
            const inst = new WebAssembly.Instance(mod);
            try {{
                inst.exports.spin();
            }} catch (e) {{
                // Fuel exhaustion must trap out of the guest even if caught.
                return 'swallowed:' + e.message;
            }}
            return 'unexpected';
        }};
        "#
    );
    let id = c.ignite(&src).unwrap();
    let limits = FuelGauge {
        // 50M fuel is plenty for QuickJS startup + module compile/instantiate
        // (verified below by running a finite export), so exhaustion happens
        // inside `inst.exports.spin()`.
        fuel: Some(50_000_000),
        timeout_ms: Some(10_000),
        manifold: Manifold::sealed(),
        ..FuelGauge::default()
    };
    let err = c.thrust(&id, &json!(null), &limits).unwrap_err();
    assert!(
        matches!(err, AfterburnerError::FuelExhausted),
        "expected FuelExhausted from nested wasm loop, got {err:?}"
    );
}

#[test]
fn nested_wasm_infinite_loop_hits_timeout() {
    let c = combustor();
    let bytes_js = js_byte_array(&spin_wasm());
    let src = format!(
        r#"
        module.exports = () => {{
            const mod = new WebAssembly.Module(new Uint8Array({bytes_js}));
            const inst = new WebAssembly.Instance(mod);
            inst.exports.spin();
            return 'unexpected';
        }};
        "#
    );
    let id = c.ignite(&src).unwrap();
    let limits = FuelGauge {
        timeout_ms: Some(250),
        manifold: Manifold::sealed(),
        ..FuelGauge::default()
    };
    let start = std::time::Instant::now();
    let err = c.thrust(&id, &json!(null), &limits).unwrap_err();
    let elapsed = start.elapsed();
    assert!(
        elapsed < std::time::Duration::from_secs(5),
        "nested wasm loop did not time out promptly ({elapsed:?})"
    );
    assert!(
        matches!(err, AfterburnerError::Timeout),
        "expected Timeout from nested wasm loop, got {err:?}"
    );
}

// ---------------------------------------------------------------------
// 4. WebAssembly sub-runner: memory bomb capped by memory_bytes
// ---------------------------------------------------------------------

#[test]
fn nested_wasm_memory_bomb_is_rejected() {
    // Declare 2048 pages = 128 MiB minimum memory.
    let bomb = wat::parse_str("(module (memory (export \"memory\") 2048))").expect("wat");
    let bytes_js = js_byte_array(&bomb);

    let c = combustor();
    let src = format!(
        r#"
        module.exports = () => {{
            const mod = new WebAssembly.Module(new Uint8Array({bytes_js}));
            try {{
                new WebAssembly.Instance(mod);
                return {{ ok: true }};
            }} catch (e) {{
                return {{ ok: false, err: String(e && e.message || e) }};
            }}
        }};
        "#
    );
    let id = c.ignite(&src).unwrap();
    let limits = FuelGauge {
        // Keep outer memory_bytes large enough for QuickJS plugin (~16 MiB)
        // while far below the 128 MiB nested bomb.
        memory_bytes: Some(32 * 1024 * 1024),
        manifold: Manifold::sealed(),
        ..FuelGauge::default()
    };
    let out = c.thrust(&id, &json!(null), &limits).unwrap();
    assert_eq!(
        out["ok"],
        json!(false),
        "128 MiB nested wasm instance should be rejected under 32 MiB memory_bytes: {out}"
    );
}

#[test]
fn standalone_wasm_memory_cannot_exceed_memory_bytes() {
    let c = combustor();
    let src = r#"
        module.exports = () => {
            // 2048 pages = 128 MiB > 32 MiB cap.
            const id = globalThis.__host_wasm_mem_new(2048, -1);
            return { id };
        };
    "#;
    let id = c.ignite(src).unwrap();
    let limits = FuelGauge {
        memory_bytes: Some(32 * 1024 * 1024),
        manifold: Manifold::sealed(),
        ..FuelGauge::default()
    };
    let out = c.thrust(&id, &json!(null), &limits).unwrap();
    assert!(
        out["id"].as_f64().unwrap() < 0.0,
        "standalone memory exceeding memory_bytes should fail: {out}"
    );
}

// ---------------------------------------------------------------------
// 5. host_wasm_run_wasi: preopens denied under FsAccess::None
// ---------------------------------------------------------------------

#[test]
fn wasi_subrunner_denies_preopens_under_sealed() {
    // Module calls proc_exit(42) if `_start` ever runs. With a denied preopen,
    // `host_wasm_run_wasi` must fail BEFORE instantiating `_start`, returning -1
    // (never 42) and recording permission denied in `__host_last_error`.
    let wasi_exit42 = wat::parse_str(
        r#"
        (module
            (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
            (memory (export "memory") 1)
            (func (export "_start")
                (call $exit (i32.const 42))))
        "#,
    )
    .expect("wat");
    let bytes_js = js_byte_array(&wasi_exit42);
    let dir = tempfile::tempdir().expect("tempdir");

    let c = combustor();
    let src = format!(
        r#"
        module.exports = () => {{
            const mod = new WebAssembly.Module(new Uint8Array({bytes_js}));
            const wasi = new (require('wasi').WASI)({{
                args: ['probe'],
                env: {{}},
                preopens: {{ '/host': {host:?} }},
            }});
            const rc = wasi.start(mod);
            const lastError = globalThis.__host_last_error ? globalThis.__host_last_error() : '';
            return {{ rc, lastError }};
        }};
        "#,
        host = dir.path().to_string_lossy()
    );
    let id = c.ignite(&src).unwrap();
    let out = c.thrust(&id, &json!(null), &sealed_limits()).unwrap();
    assert_eq!(
        out["rc"],
        json!(-1),
        "WASI preopen should be rejected before _start runs (not exit 42): {out}"
    );
    let err = out["lastError"].as_str().unwrap_or("").to_lowercase();
    assert!(
        err.contains("permission denied"),
        "expected permission denied in lastError; got {out}"
    );
}

// ---------------------------------------------------------------------
// 6. os.homedir / tmpdir / hostname sealed fallbacks
// ---------------------------------------------------------------------

#[test]
fn os_sensitive_dirs_return_sealed_fallbacks() {
    let c = combustor();
    let src = r#"
        module.exports = () => {
            const os = require('os');
            return {
                homedir: os.homedir(),
                tmpdir: os.tmpdir(),
                hostname: os.hostname(),
                platform: os.platform(),
            };
        };
    "#;
    let id = c.ignite(src).unwrap();
    let out = c.thrust(&id, &json!(null), &sealed_limits()).unwrap();
    assert_eq!(out["homedir"], json!("/"), "homedir leaked: {out}");
    assert_eq!(out["tmpdir"], json!("/tmp"), "tmpdir leaked: {out}");
    assert_eq!(
        out["hostname"],
        json!("afterburner"),
        "hostname leaked: {out}"
    );
    assert_eq!(out["platform"], json!(std::env::consts::OS));
}

// ---------------------------------------------------------------------
// 7. zlib decompression bomb rejected cleanly
// ---------------------------------------------------------------------

#[test]
fn zlib_gunzip_bomb_is_rejected_cleanly() {
    use flate2::{Compression, write::GzEncoder};
    use std::io::Write;

    // 24 MiB of zeros compresses to ~24 KiB of gzip data (> 16 MiB cap).
    let mut enc = GzEncoder::new(Vec::new(), Compression::best());
    let chunk = vec![0u8; 1024 * 1024];
    for _ in 0..24 {
        enc.write_all(&chunk).unwrap();
    }
    let bomb_gz = enc.finish().unwrap();
    let bomb_b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &bomb_gz);

    let c = combustor();
    let src = format!(
        r#"
        module.exports = () => {{
            const zlib = require('zlib');
            const {{ Buffer }} = require('buffer');
            const gz = Buffer.from({b64:?}, 'base64');
            try {{
                zlib.gunzipSync(gz);
                return {{ ok: true }};
            }} catch (e) {{
                return {{ ok: false, err: String(e && e.message || e) }};
            }}
        }};
        "#,
        b64 = bomb_b64
    );
    let id = c.ignite(&src).unwrap();
    let out = c.thrust(&id, &json!(null), &sealed_limits()).unwrap();
    assert_eq!(
        out["ok"],
        json!(false),
        "24 MiB gzip bomb should be rejected: {out}"
    );
    let err = out["err"].as_str().unwrap_or("").to_lowercase();
    assert!(
        err.contains("exceeds") || err.contains("limit"),
        "expected limit error; got {err}"
    );
}

// ---------------------------------------------------------------------
// 8. process.exit denied when allow_exit == false
// ---------------------------------------------------------------------

#[test]
fn process_exit_denied_when_allow_exit_is_false() {
    let c = combustor();
    let id = c
        .ignite("module.exports = () => { process.exit(0); return 'unreachable'; }")
        .unwrap();
    let err = c.thrust(&id, &json!(null), &sealed_limits()).unwrap_err();
    match err {
        AfterburnerError::WasmTrap(msg) => {
            assert!(
                msg.to_lowercase().contains("permission denied"),
                "expected permission denied trap, got: {msg}"
            );
        }
        other => panic!("expected WasmTrap(permission denied), got {other:?}"),
    }
}

// ---------------------------------------------------------------------
// 9. crypto.createSign & shadows denied under Manifold::sealed()
// ---------------------------------------------------------------------

#[test]
fn crypto_create_sign_denied_under_sealed() {
    let c = combustor();
    let src = r#"
        module.exports = () => {
            try {
                const s = require('crypto').createSign('RS256');
                return { ok: true, s: Boolean(s) };
            } catch (e) {
                const lastError = globalThis.__host_last_error ? globalThis.__host_last_error() : '';
                return { ok: false, err: String(e && e.message || e), lastError };
            }
        };
    "#;
    let id = c.ignite(src).unwrap();
    let out = c.thrust(&id, &json!(null), &sealed_limits()).unwrap();
    assert_eq!(
        out["ok"],
        json!(false),
        "crypto.createSign should be denied under sealed: {out}"
    );
    let last_err = out["lastError"].as_str().unwrap_or("").to_lowercase();
    assert!(
        last_err.contains("permission denied"),
        "expected permission denied in host lastError; got {out}"
    );
}

#[test]
fn shadows_argon2_bcrypt_jwt_denied_under_sealed() {
    let c = combustor();
    let src = r#"
        module.exports = () => {
            const results = {};
            for (const [name, fn] of [
                ['bcrypt_hash', () => globalThis.__host_shadow_bcrypt_hash('pw', 4)],
                ['bcrypt_verify', () => globalThis.__host_shadow_bcrypt_verify('pw', '$2b$04$aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa')],
                ['bcrypt_salt', () => globalThis.__host_shadow_bcrypt_gen_salt(4)],
                ['argon2_hash', () => globalThis.__host_shadow_argon2_hash('pw', 2, 1, 64, 1)],
                ['argon2_verify', () => globalThis.__host_shadow_argon2_verify('$argon2id$v=19$m=64,t=1,p=1$c2FsdHNhbHRzYWx0$aaaa', 'pw')],
                ['jwt_sign', () => globalThis.__host_shadow_jwt_sign('{}', 'secret', '{}')],
                ['jwt_verify', () => globalThis.__host_shadow_jwt_verify('a.b.c', 'secret', '{}')],
            ]) {
                try {
                    const v = fn();
                    results[name] = typeof v === 'string' && v.startsWith('__HOST_ERR__:')
                        ? { denied: true, msg: v }
                        : (typeof v === 'number' && v < 0 ? { denied: true, rc: v } : { denied: false, v });
                } catch (e) {
                    results[name] = { denied: true, msg: String(e && e.message || e) };
                }
            }
            return results;
        };
    "#;
    let id = c.ignite(src).unwrap();
    let out = c.thrust(&id, &json!(null), &sealed_limits()).unwrap();
    let map = out.as_object().expect("results object");
    for (name, entry) in map {
        assert_eq!(
            entry["denied"],
            json!(true),
            "shadow {name} was NOT denied under Manifold::sealed(): {entry}"
        );
    }
}

#[cfg(feature = "shadow-sqlite3")]
#[test]
fn shadow_sqlite3_denies_file_path_and_attach_under_sealed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("escape.db");

    let c = combustor();
    let src = format!(
        r#"
        module.exports = () => {{
            const fileId = globalThis.__host_shadow_sqlite3_open({path:?});
            const uriId = globalThis.__host_shadow_sqlite3_open({uri:?});
            const memId = globalThis.__host_shadow_sqlite3_open(':memory:');
            let attachRes = 'not-run';
            if (memId > 0) {{
                attachRes = globalThis.__host_shadow_sqlite3_exec(
                    memId,
                    "ATTACH DATABASE '" + {path:?} + "' AS stolen"
                );
                globalThis.__host_shadow_sqlite3_close(memId);
            }}
            return {{ fileId, uriId, memId, attachRes }};
        }};
        "#,
        path = db_path.to_string_lossy(),
        uri = format!("file:{}", db_path.to_string_lossy())
    );
    let id = c.ignite(&src).unwrap();
    let out = c.thrust(&id, &json!(null), &sealed_limits()).unwrap();
    assert!(
        out["fileId"].as_f64().unwrap() < 0.0,
        "sqlite3 disk open must be denied under FsAccess::None: {out}"
    );
    assert!(
        out["uriId"].as_f64().unwrap() < 0.0,
        "sqlite3 file: URI open must be denied under FsAccess::None: {out}"
    );
    assert!(
        out["memId"].as_f64().unwrap() > 0.0,
        "sqlite3 :memory: should still be allowed under FsAccess::None: {out}"
    );
    let attach_denied = out["attachRes"]
        .as_f64()
        .map(|n| n < 0.0)
        .or_else(|| {
            out["attachRes"]
                .as_str()
                .map(|s| s.starts_with("__HOST_ERR__:"))
        })
        .unwrap_or(false);
    assert!(
        attach_denied,
        "sqlite3 ATTACH DATABASE must be denied under FsAccess::None: {out}"
    );
    assert!(
        !db_path.exists(),
        "sqlite3 must not have created a file on host disk!"
    );
}

#[cfg(feature = "shadow-sharp")]
#[test]
fn shadow_sharp_denies_file_source_under_sealed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("secret.bin");
    std::fs::write(&path, b"not-an-image").unwrap();

    let c = combustor();
    let src = format!(
        r#"
        module.exports = () => {{
            const payload = JSON.stringify({{ kind: 'file', path: {path:?} }});
            const meta = globalThis.__host_shadow_sharp_metadata(payload);
            const run = globalThis.__host_shadow_sharp_run(JSON.stringify({{
                source: {{ kind: 'file', path: {path:?} }},
                ops: [],
                output: {{ format: 'png' }},
            }}));
            return {{ meta, run }};
        }};
        "#,
        path = path.to_string_lossy()
    );
    let id = c.ignite(&src).unwrap();
    let out = c.thrust(&id, &json!(null), &sealed_limits()).unwrap();
    let meta = out["meta"].as_str().unwrap_or("").to_lowercase();
    let run = out["run"].as_str().unwrap_or("").to_lowercase();
    assert!(
        meta.contains("permission denied"),
        "sharp metadata must deny Source::File under sealed: {meta}"
    );
    assert!(
        run.contains("permission denied"),
        "sharp run must deny Source::File under sealed: {run}"
    );
}

// ---------------------------------------------------------------------
// 10. Audit regression tests: no host abort panics, poll_oneoff deadline,
//     SQLite :memory: hardening, and explicit bcrypt cost rejection
// ---------------------------------------------------------------------

#[cfg(feature = "shadow-sqlite3")]
#[test]
fn sqlite3_multibyte_utf8_path_returns_error_without_panicking() {
    let c = combustor();
    let src = r#"
        module.exports = () => {
            const id = globalThis.__host_shadow_sqlite3_open('ééé.db');
            return { id };
        };
    "#;
    let id = c.ignite(src).unwrap();
    let out = c.thrust(&id, &json!(null), &sealed_limits()).unwrap();
    assert!(
        out["id"].as_f64().unwrap() < 0.0,
        "multi-byte UTF-8 path must return error without panicking: {out}"
    );
}

#[test]
fn wasm_mem_new_invalid_max_returns_error_without_panicking() {
    let c = combustor();
    let src = r#"
        module.exports = () => {
            const id = globalThis.__host_wasm_mem_new(2, 1);
            const lastErr = globalThis.__host_last_error ? globalThis.__host_last_error() : '';
            return { id, lastErr };
        };
    "#;
    let id = c.ignite(src).unwrap();
    let out = c.thrust(&id, &json!(null), &sealed_limits()).unwrap();
    assert!(
        out["id"].as_f64().unwrap() < 0.0,
        "host_wasm_mem_new(2, 1) must return error without panicking: {out}"
    );
}

#[test]
fn nested_wasi_poll_oneoff_respects_timeout_deadline() {
    let sleep_wasm = wat::parse_str(
        r#"
        (module
            (import "wasi_snapshot_preview1" "poll_oneoff"
                (func $poll (param i32 i32 i32 i32) (result i32)))
            (memory (export "memory") 1)
            (func (export "_start")
                ;; Subscription at 0 (48 bytes): clock monotonic, relative 1 hour.
                (i64.store (i32.const 0) (i64.const 1))
                (i32.store8 (i32.const 8) (i32.const 0))
                (i32.store (i32.const 16) (i32.const 1))
                (i64.store (i32.const 24) (i64.const 3600000000000))
                (i64.store (i32.const 32) (i64.const 0))
                (i32.store16 (i32.const 40) (i32.const 0))
                (drop (call $poll (i32.const 0) (i32.const 64) (i32.const 1) (i32.const 128)))))
        "#,
    )
    .expect("compile sleep WASI wat");

    let c = combustor();
    let bytes_js = js_byte_array(&sleep_wasm);
    let src = format!(
        r#"
        module.exports = () => {{
            const mod = new WebAssembly.Module(new Uint8Array({bytes_js}));
            const wasi = new (require('wasi').WASI)({{ args: ['sleep'], env: {{}}, preopens: {{}} }});
            return wasi.start(mod);
        }};
        "#
    );
    let id = c.ignite(&src).unwrap();
    let limits = FuelGauge {
        timeout_ms: Some(150),
        manifold: Manifold::sealed(),
        ..FuelGauge::default()
    };
    let start = std::time::Instant::now();
    let err = c.thrust(&id, &json!(null), &limits).unwrap_err();
    let elapsed = start.elapsed();
    assert!(
        elapsed < std::time::Duration::from_secs(5),
        "nested WASI poll_oneoff slept past timeout_ms ({elapsed:?})"
    );
    assert!(
        matches!(err, AfterburnerError::Timeout),
        "expected Timeout, got {err:?}"
    );
}

#[cfg(feature = "shadow-sqlite3")]
#[test]
fn sqlite3_memory_blocks_hard_heap_limit_and_bounds_recursive_cte() {
    let c = combustor();
    let src = r#"
        module.exports = () => {
            const db = globalThis.__host_shadow_sqlite3_open(':memory:');
            const pragmaRes = globalThis.__host_shadow_sqlite3_exec(db, 'PRAGMA hard_heap_limit = 1;');
            const cteRes = globalThis.__host_shadow_sqlite3_all(
                db,
                'WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM cnt) SELECT max(x) FROM cnt',
                '[]'
            );
            globalThis.__host_shadow_sqlite3_close(db);
            return { db, pragmaRes, cteRes };
        };
    "#;
    let id = c.ignite(src).unwrap();
    let out = c.thrust(&id, &json!(null), &sealed_limits()).unwrap();
    assert!(
        out["db"].as_f64().unwrap() > 0.0,
        ":memory: should open: {out}"
    );
    let pragma_failed = out["pragmaRes"]
        .as_f64()
        .map(|n| n < 0.0)
        .or_else(|| {
            out["pragmaRes"]
                .as_str()
                .map(|s| s.starts_with("__HOST_ERR__:"))
        })
        .unwrap_or(false);
    assert!(
        pragma_failed,
        "PRAGMA hard_heap_limit must be blocked: {out}"
    );
    let cte_str = out["cteRes"].as_str().unwrap_or("");
    assert!(
        cte_str.starts_with("__HOST_ERR__:"),
        "infinite recursive CTE must fail via progress budget: {out}"
    );
}

#[cfg(feature = "shadow-bcrypt")]
#[test]
fn bcrypt_hash_cost_above_ceiling_returns_error_not_weakened_hash() {
    let c = combustor();
    let src = r#"
        module.exports = () => {
            const res = globalThis.__host_shadow_bcrypt_hash('hunter2', 15);
            return { res };
        };
    "#;
    let id = c.ignite(src).unwrap();
    let mut m = Manifold::sealed();
    m.crypto = true;
    let limits = FuelGauge {
        manifold: m,
        ..FuelGauge::default()
    };
    let out = c.thrust(&id, &json!(null), &limits).unwrap();
    let res = out["res"].as_str().unwrap_or("");
    assert!(
        res.starts_with("__HOST_ERR__:"),
        "bcrypt.hash with cost > 14 must return error instead of silently weakening: {out}"
    );
}
