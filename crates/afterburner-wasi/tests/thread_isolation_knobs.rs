// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 vertexclique
// Licensed under the Business Source License 1.1.
// Change Date: 10 years after this version's release. Change License: Apache-2.0.

//! Proof that `WasmConfig::parallel_compilation` and
//! `WasmConfig::spawn_epoch_ticker` each independently control whether
//! `WasmCombustor` touches a thread beyond the caller's own.
//!
//! Linux-only: thread enumeration reads `/proc/self/task`, the only
//! zero-dependency way to get ground-truth OS thread counts/names. This
//! is an integration test file so it is its own process (Cargo compiles
//! every `tests/*.rs` file to a separate binary) - required for a sound
//! "no thread was spawned" claim, because `rayon`'s global worker pool
//! is process-global and lazily initialized exactly once: if any other
//! test in the same process had already triggered a parallel compile
//! first, an in-process assertion here would be order-dependent and
//! flaky. Each phase below instead asserts a *delta* against a baseline
//! captured at the top of this test, so the claim holds regardless of
//! what (if anything) ran before it in this process - which, being a
//! dedicated single-test integration binary, is nothing.
#![cfg(target_os = "linux")]

use afterburner_core::Combustor;
use afterburner_wasi::{WasmCombustor, WasmConfig};

/// Zero-import WAT module, several exported functions so a real compile
/// has more than a single trivial unit of work to (not) parallelize.
/// `register_precompiled` only compiles + type-checks it here; it is
/// never instantiated, so it needs no WASI plumbing.
const FRESH_WAT: &str = r#"(module
  (func (export "f0") (result i32) i32.const 0)
  (func (export "f1") (result i32) i32.const 1)
  (func (export "f2") (result i32) i32.const 2)
  (func (export "f3") (result i32) i32.const 3)
  (func (export "f4") (result i32) i32.const 4)
  (func (export "f5") (result i32) i32.const 5)
  (func (export "f6") (result i32) i32.const 6)
  (func (export "f7") (result i32) i32.const 7)
)"#;

fn thread_count() -> usize {
    std::fs::read_dir("/proc/self/task")
        .expect("read /proc/self/task")
        .count()
}

fn thread_names() -> Vec<String> {
    std::fs::read_dir("/proc/self/task")
        .expect("read /proc/self/task")
        .filter_map(|entry| entry.ok())
        .filter_map(|entry| std::fs::read_to_string(entry.path().join("comm")).ok())
        .map(|name| name.trim().to_string())
        .collect()
}

#[test]
fn parallel_compilation_and_epoch_ticker_are_independently_attributable() {
    let baseline = thread_count();

    // ---- Phase 1: both knobs off -----------------------------------
    // A real fresh compile (register_precompiled never disk-caches, so
    // this always exercises Cranelift) must add zero threads: no rayon
    // worker pool, no epoch ticker.
    {
        let combustor = WasmCombustor::new(WasmConfig {
            parallel_compilation: Some(false),
            spawn_epoch_ticker: Some(false),
            ..Default::default()
        })
        .unwrap();
        combustor
            .register_precompiled(FRESH_WAT.as_bytes(), "wasm32-wasip1")
            .unwrap();
        assert_eq!(
            thread_count(),
            baseline,
            "parallel_compilation(false) + spawn_epoch_ticker(false) must add zero threads; \
             names={:?}",
            thread_names()
        );
    }
    assert_eq!(
        thread_count(),
        baseline,
        "thread count must return to baseline once the combustor is dropped"
    );

    // ---- Phase 2: epoch ticker on alone (parallel_compilation off) --
    // Isolates the ticker's contribution: exactly one thread appears,
    // and it is the one named by `WasmCombustor::new`'s ticker spawn.
    {
        let combustor = WasmCombustor::new(WasmConfig {
            parallel_compilation: Some(false),
            spawn_epoch_ticker: Some(true),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(
            thread_count(),
            baseline + 1,
            "spawn_epoch_ticker(true) alone must add exactly one thread; names={:?}",
            thread_names()
        );
        assert!(
            thread_names()
                .iter()
                .any(|name| name.starts_with("afterburner-epo")),
            "the added thread must be the named epoch ticker; names={:?}",
            thread_names()
        );
        drop(combustor);
        // `Drop for WasmCombustor` joins the ticker synchronously.
        assert_eq!(
            thread_count(),
            baseline,
            "dropping the combustor must join the ticker thread back out"
        );
    }

    // ---- Phase 3: parallel_compilation on alone (ticker off) --------
    // Isolates rayon's contribution. Skipped on a single-core host,
    // where rayon's global pool has no extra worker to spawn, and when
    // compiled without the `parallel-compilation` Cargo feature.
    #[cfg(feature = "parallel-compilation")]
    {
        let available_parallelism = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);
        if available_parallelism > 1 {
            let combustor = WasmCombustor::new(WasmConfig {
                parallel_compilation: Some(true),
                spawn_epoch_ticker: Some(false),
                ..Default::default()
            })
            .unwrap();
            combustor
                .register_precompiled(FRESH_WAT.as_bytes(), "wasm32-wasip1")
                .unwrap();
            assert!(
                thread_count() > baseline,
                "parallel_compilation(true) must spawn at least one rayon worker thread on a \
                 {available_parallelism}-core host; before={baseline} after={}",
                thread_count()
            );
        }
    }

    // ---- Phase 4: nested WebAssembly under timeout spawns no ticker --
    // `thrust()` lazily initializes the process-global nuclei executor once,
    // so warm that up with a trivial script first, then verify nested
    // WebAssembly under `timeout_ms` adds zero threads (no ungoverned
    // `afterburner-wasm-loader-epoch` or `afterburner-epo*` thread).
    {
        let combustor = WasmCombustor::new(WasmConfig {
            parallel_compilation: Some(false),
            spawn_epoch_ticker: Some(false),
            ..Default::default()
        })
        .unwrap();
        let limits = afterburner_core::FuelGauge {
            timeout_ms: Some(5_000),
            ..afterburner_core::FuelGauge::default()
        };
        let warmup_id = combustor.ignite("module.exports = () => 1;").unwrap();
        assert_eq!(
            combustor
                .thrust(&warmup_id, &serde_json::json!(null), &limits)
                .unwrap(),
            serde_json::json!(1)
        );
        let after_warmup = thread_count();

        let nested_id = combustor
            .ignite(
                r#"module.exports = () => {
                    const wasm = new Uint8Array([0,97,115,109,1,0,0,0,1,5,1,96,0,1,127,3,2,1,0,7,5,1,1,102,0,0,10,6,1,4,0,65,42,11]);
                    const inst = new WebAssembly.Instance(new WebAssembly.Module(wasm));
                    return inst.exports.f();
                };"#,
            )
            .unwrap();
        let out = combustor
            .thrust(&nested_id, &serde_json::json!(null), &limits)
            .unwrap();
        assert_eq!(out, serde_json::json!(42));
        assert_eq!(
            thread_count(),
            after_warmup,
            "nested WebAssembly under timeout_ms with spawn_epoch_ticker(false) must add zero \
             threads beyond the executor warmup; names={:?}",
            thread_names()
        );
        assert!(
            !thread_names()
                .iter()
                .any(|name| name.starts_with("afterburner-")),
            "no afterburner epoch ticker thread should exist when spawn_epoch_ticker(false); \
             names={:?}",
            thread_names()
        );

        // Zero threads must not mean unbounded: with nothing ticking any
        // engine, a nested infinite loop under a fuel budget still stops.
        let spin = wat::parse_str(r#"(module (func (export "spin") (loop (br 0))))"#).unwrap();
        let bytes = spin
            .iter()
            .map(|b| b.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let spin_id = combustor
            .ignite(&format!(
                r#"module.exports = () => {{
                    const inst = new WebAssembly.Instance(new WebAssembly.Module(new Uint8Array([{bytes}])));
                    inst.exports.spin();
                    return 'unbounded';
                }};"#
            ))
            .unwrap();
        let fuel_limits = afterburner_core::FuelGauge {
            fuel: Some(50_000_000),
            timeout_ms: Some(60_000),
            ..afterburner_core::FuelGauge::default()
        };
        // Run it on a helper thread so a lost bound fails here instead of
        // hanging the test.
        let (tx, rx) = std::sync::mpsc::channel();
        let combustor = std::sync::Arc::new(combustor);
        let runner = {
            let combustor = std::sync::Arc::clone(&combustor);
            std::thread::spawn(move || {
                let _ = tx.send(combustor.thrust(&spin_id, &serde_json::json!(null), &fuel_limits));
            })
        };
        let err = rx
            .recv_timeout(std::time::Duration::from_secs(20))
            .expect("nested infinite loop under a fuel budget did not stop")
            .unwrap_err();
        assert!(
            matches!(err, afterburner_core::AfterburnerError::FuelExhausted),
            "nested infinite loop under a fuel budget must exhaust it, got {err:?}"
        );
        runner.join().unwrap();
        assert_eq!(thread_count(), after_warmup);
    }
}
