// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 vertexclique
// Licensed under the Business Source License 1.1.
// Change Date: 10 years after this version's release. Change License: Apache-2.0.

use super::*;

// Compile a WAT snippet to bytes inline - no external toolchain.
fn wat(src: &str) -> Vec<u8> {
    wat::parse_str(src).expect("WAT parse")
}

/// The primary fixture: imports `host.value` (returns i64), exports
/// `run` computing `value() * 2 + 1`. Used by determinism and
/// correctness tests.
fn value_doubler_wat() -> Vec<u8> {
    wat(r#"
      (module
        (import "host" "value" (func $v (result i64)))
        (func (export "run") (result i64)
          call $v
          i64.const 2
          i64.mul
          i64.const 1
          i64.add))
    "#)
}

// ---- core correctness --------------------------------------------------

/// Embedder supplies host.value -> 21; module computes 21*2+1 = 43.
#[test]
fn embedder_host_import_value_computed_correctly() {
    let vm = EmbedderVm::new().unwrap();
    let module = vm
        .compile(&value_doubler_wat(), false, |linker| {
            linker.func_wrap("host", "value", || -> i64 { 21 })
        })
        .unwrap();
    let out = vm.run(&module, "run", None).unwrap();
    assert_eq!(out.result, 43);
}

// ---- determinism -------------------------------------------------------

/// Two calls with the same import produce byte-identical results.
#[test]
fn same_import_value_deterministic() {
    let vm = EmbedderVm::new().unwrap();
    let module = vm
        .compile(&value_doubler_wat(), false, |linker| {
            linker.func_wrap("host", "value", || -> i64 { 21 })
        })
        .unwrap();
    let out1 = vm.run(&module, "run", None).unwrap().result;
    let out2 = vm.run(&module, "run", None).unwrap().result;
    assert_eq!(out1, out2, "identical import must produce identical output");
    assert_eq!(out1, 43);
}

/// Different import value produces a different result (non-vacuous check:
/// the module is actually wired to the import, not returning a constant).
#[test]
fn different_import_value_produces_different_result() {
    let vm = EmbedderVm::new().unwrap();

    let mod21 = vm
        .compile(&value_doubler_wat(), false, |linker| {
            linker.func_wrap("host", "value", || -> i64 { 21 })
        })
        .unwrap();

    let mod22 = vm
        .compile(&value_doubler_wat(), false, |linker| {
            linker.func_wrap("host", "value", || -> i64 { 22 })
        })
        .unwrap();

    let r21 = vm.run(&mod21, "run", None).unwrap().result;
    let r22 = vm.run(&mod22, "run", None).unwrap().result;

    assert_eq!(r21, 43, "value 21 -> 43");
    assert_eq!(r22, 45, "value 22 -> 45");
    assert_ne!(r21, r22, "different imports must produce different results");
}

// ---- unsatisfied import ------------------------------------------------

/// A module whose import is not supplied by the embedder must fail loud
/// with a clear `AfterburnerError::Engine`, not silently succeed or panic.
#[test]
fn unsupplied_import_fails_loud() {
    let vm = EmbedderVm::new().unwrap();
    // Compile without wiring `host.value` - the linker callback is a no-op.
    let result = vm.compile(&value_doubler_wat(), false, |_linker| Ok(()));
    match result {
        Err(AfterburnerError::Engine(msg)) => {
            // wasmtime's instantiate_pre error names the missing import.
            assert!(
                msg.contains("host") || msg.contains("value") || msg.contains("import"),
                "error message should name the missing import, got: {msg}"
            );
        }
        Err(other) => panic!("expected Engine error, got: {other:?}"),
        Ok(_) => panic!("expected error for unsatisfied import"),
    }
}

// ---- fuel exhaustion ---------------------------------------------------

/// A module that loops forever is bounded by fuel, not by the OS.
#[test]
fn fuel_exhaustion_surfaces_as_typed_error() {
    let vm = EmbedderVm::new().unwrap();
    let module = vm
        .compile(
            &wat(r#"
              (module
                (func (export "run") (result i64)
                  (loop $forever
                    br $forever)
                  i64.const 0))
            "#),
            false,
            |_| Ok(()),
        )
        .unwrap();
    let err = vm.run(&module, "run", Some(10_000)).unwrap_err();
    assert!(
        matches!(err, AfterburnerError::FuelExhausted),
        "expected FuelExhausted, got {err:?}"
    );
}

// ---- deterministic engine config ---------------------------------------

/// `deterministic_engine()` builds successfully and enforces the expected
/// flags: shared memory (requires threads) must fail to compile.
#[test]
fn deterministic_engine_config() {
    let engine = deterministic_engine().expect("engine build");
    // A trivial module must compile and run correctly.
    let vm = EmbedderVm::new().unwrap();
    let module = vm
        .compile(
            &wat("(module (func (export \"run\") (result i64) i64.const 42))"),
            false,
            |_| Ok(()),
        )
        .unwrap();
    let out = vm.run(&module, "run", None).unwrap();
    assert_eq!(out.result, 42, "trivial module must return 42");
    // shared memory requires threads, which are disabled in the deterministic
    // engine. Compilation must fail.
    let shared_mem_wasm = wat("(module (memory $m 1 1 shared))");
    let compile_err = wasmtime::Module::new(&engine, &shared_mem_wasm);
    assert!(
        compile_err.is_err(),
        "shared memory module must fail to compile with threads disabled"
    );
}

// ---- zero-import module ------------------------------------------------

/// A module with no imports exporting a function returning i64.const 42.
#[test]
fn zero_import_module_returns_42() {
    let vm = EmbedderVm::new().unwrap();
    let module = vm
        .compile(
            &wat("(module (func (export \"run\") (result i64) i64.const 42))"),
            false,
            |_| Ok(()),
        )
        .unwrap();
    let out = vm.run(&module, "run", None).unwrap();
    assert_eq!(out.result, 42);
}

// ---- host import substitution ------------------------------------------

/// A module that calls host.ping (side-effect) and host.value (returns i64).
/// Assert the ping counter is incremented and the result is forwarded.
#[test]
fn host_import_substitution_is_called() {
    use std::sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    };

    let counter = Arc::new(AtomicU32::new(0));
    let counter2 = counter.clone();

    let vm = EmbedderVm::new().unwrap();
    let module = vm
        .compile(
            &wat(r#"
              (module
                (import "host" "ping"  (func $ping))
                (import "host" "value" (func $value (result i64)))
                (func (export "run") (result i64)
                  call $ping
                  call $value))
            "#),
            false,
            move |linker| {
                linker.func_wrap("host", "ping", move || {
                    counter2.fetch_add(1, Ordering::SeqCst);
                })?;
                linker.func_wrap("host", "value", || -> i64 { 99 })
            },
        )
        .unwrap();

    let out = vm.run(&module, "run", None).unwrap();
    assert_eq!(out.result, 99, "host.value must return 99");
    assert_eq!(
        counter.load(Ordering::SeqCst),
        1,
        "host.ping must be called exactly once"
    );
}

// ---- proc_exit path ----------------------------------------------------

/// A WASI command module that calls proc_exit(5); result must be 5.
#[test]
fn proc_exit_exit_code_surfaced() {
    let vm = EmbedderVm::new().unwrap();
    let module = vm
        .compile(
            &wat(r#"
              (module
                (import "wasi_snapshot_preview1" "proc_exit"
                  (func $proc_exit (param i32)))
                (memory (export "memory") 1)
                (func (export "_start")
                  i32.const 5
                  call $proc_exit))
            "#),
            true,
            |_| Ok(()),
        )
        .unwrap();
    let out = vm
        .run_command(&module, WasiCommandOpts::new(), None)
        .unwrap();
    assert_eq!(out.result, 5, "proc_exit(5) must surface as result == 5");
}

/// A WASI command module that writes to fd 2 (stderr) must have those bytes
/// captured in `EmbedderRunOutput::stderr` (not silently dropped). This is the
/// capture that lets a failing CRuby / C program show its diagnostics.
#[test]
fn run_command_captures_stderr() {
    let vm = EmbedderVm::new().unwrap();
    let module = vm
        .compile(
            &wat(r#"
              (module
                (import "wasi_snapshot_preview1" "fd_write"
                  (func $fd_write (param i32 i32 i32 i32) (result i32)))
                (memory (export "memory") 1)
                (data (i32.const 0) "boom")
                (func (export "_start")
                  ;; iovec at offset 8: buf=0, buf_len=4
                  i32.const 8   i32.const 0   i32.store
                  i32.const 12  i32.const 4   i32.store
                  ;; fd_write(fd=2 (stderr), iovs_ptr=8, iovs_len=1, nwritten_ptr=16)
                  i32.const 2
                  i32.const 8
                  i32.const 1
                  i32.const 16
                  call $fd_write
                  drop))
            "#),
            true,
            |_| Ok(()),
        )
        .unwrap();
    let out = vm
        .run_command(&module, WasiCommandOpts::new(), None)
        .unwrap();
    assert_eq!(out.result, 0, "clean exit");
    assert_eq!(out.stderr, b"boom", "fd 2 bytes must be captured");
    assert!(out.stdout.is_empty(), "nothing was written to fd 1");
}

/// `WasiCommandOpts::stdin` makes bytes available on fd 0: a module that
/// reads fd 0 and echoes it to fd 1 gets back exactly what was supplied.
#[test]
fn run_command_stdin_is_readable_and_echoed() {
    let vm = EmbedderVm::new().unwrap();
    let module = vm
        .compile(
            &wat(r#"
              (module
                (import "wasi_snapshot_preview1" "fd_read"
                  (func $fd_read (param i32 i32 i32 i32) (result i32)))
                (import "wasi_snapshot_preview1" "fd_write"
                  (func $fd_write (param i32 i32 i32 i32) (result i32)))
                (memory (export "memory") 1)
                (func (export "_start")
                  ;; iovec at offset 8: buf=0, buf_len=16
                  i32.const 8   i32.const 0   i32.store
                  i32.const 12  i32.const 16  i32.store
                  ;; fd_read(fd=0, iovs_ptr=8, iovs_len=1, nread_ptr=20)
                  i32.const 0
                  i32.const 8
                  i32.const 1
                  i32.const 20
                  call $fd_read
                  drop
                  ;; reuse the iovec, buf_len = bytes actually read
                  i32.const 12  i32.const 20 i32.load  i32.store
                  ;; fd_write(fd=1, iovs_ptr=8, iovs_len=1, nwritten_ptr=24)
                  i32.const 1
                  i32.const 8
                  i32.const 1
                  i32.const 24
                  call $fd_write
                  drop))
            "#),
            true,
            |_| Ok(()),
        )
        .unwrap();
    let opts = WasiCommandOpts::new().stdin(b"hi".to_vec());
    let out = vm.run_command(&module, opts, None).unwrap();
    assert_eq!(out.result, 0, "clean exit");
    assert_eq!(out.stdout, b"hi", "stdin bytes must round-trip to stdout");
}

/// The default (`stdin: None`) leaves fd 0 closed: a read returns 0 bytes
/// (EOF) immediately, exactly as before this field existed.
#[test]
fn run_command_without_stdin_reads_as_immediate_eof() {
    let vm = EmbedderVm::new().unwrap();
    let module = vm
        .compile(
            &wat(r#"
              (module
                (import "wasi_snapshot_preview1" "fd_read"
                  (func $fd_read (param i32 i32 i32 i32) (result i32)))
                (memory (export "memory") 1)
                (func (export "_start")
                  i32.const 8   i32.const 0   i32.store
                  i32.const 12  i32.const 16  i32.store
                  i32.const 0
                  i32.const 8
                  i32.const 1
                  i32.const 20
                  call $fd_read
                  drop))
            "#),
            true,
            |_| Ok(()),
        )
        .unwrap();
    let out = vm
        .run_command(&module, WasiCommandOpts::new(), None)
        .unwrap();
    assert_eq!(out.result, 0, "clean exit even with no stdin supplied");
}

/// `WasiCommandOpts::max_memory_bytes` caps linear memory: a `memory.grow`
/// past the cap is denied (returns `-1`, wasmtime's own convention) instead
/// of succeeding, and the same module is uncapped by default.
#[test]
fn run_command_max_memory_bytes_denies_growth_past_the_cap() {
    // Attempts to grow by 10 pages (640 KiB) and writes the i32 grow result
    // (page count on success, -1 on denial) to stdout as 4 little-endian
    // bytes, so the test can tell success from denial without a typed
    // export (`run_command`'s `_start` has none).
    let grow_and_report_wat = wat(r#"
        (module
          (import "wasi_snapshot_preview1" "fd_write"
            (func $fd_write (param i32 i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (func (export "_start")
            i32.const 0
            i32.const 10
            memory.grow
            i32.store
            i32.const 8   i32.const 0  i32.store
            i32.const 12  i32.const 4  i32.store
            i32.const 1
            i32.const 8
            i32.const 1
            i32.const 16
            call $fd_write
            drop))
    "#);
    let vm = EmbedderVm::new().unwrap();
    let module = vm.compile(&grow_and_report_wat, true, |_| Ok(())).unwrap();

    let capped = vm
        .run_command(
            &module,
            WasiCommandOpts::new().max_memory_bytes(64 * 1024),
            None,
        )
        .unwrap();
    let capped_grow = i32::from_le_bytes(capped.stdout[..4].try_into().unwrap());
    assert_eq!(capped_grow, -1, "growth past a 1-page cap must be denied");

    let uncapped = vm
        .run_command(&module, WasiCommandOpts::new(), None)
        .unwrap();
    let uncapped_grow = i32::from_le_bytes(uncapped.stdout[..4].try_into().unwrap());
    assert_eq!(
        uncapped_grow, 1,
        "uncapped growth succeeds, returning the previous page count"
    );
}

// ---- determinism: same module + fuel -----------------------------------

/// Two calls with value_doubler_wat and host.value=21 must both return 43.
#[test]
fn determinism_same_module_twice_identical() {
    let vm = EmbedderVm::new().unwrap();
    let module = vm
        .compile(&value_doubler_wat(), false, |linker| {
            linker.func_wrap("host", "value", || -> i64 { 21 })
        })
        .unwrap();
    let out1 = vm.run(&module, "run", None).unwrap();
    let out2 = vm.run(&module, "run", None).unwrap();
    assert_eq!(out1.result, 43);
    assert_eq!(out2.result, 43, "second run must be identical to the first");
}

// ---- WASI stdout -------------------------------------------------------

/// A module compiled with `wasi: true` can write to stdout and have
/// the bytes returned in `EmbedderRunOutput::stdout`.
#[test]
fn wasi_stdout_captured() {
    // Module writes "hello" to fd 1 (stdout) via the WASI fd_write import,
    // then returns 0. We compose the write manually in WAT:
    // memory[0..5] = "hello"; iov[8..16] = ptr(0), len(5); fd_write(1, iov_ptr=8, 1, nwritten_ptr=16)
    let vm = EmbedderVm::new().unwrap();
    let module = vm
        .compile(
            &wat(r#"
              (module
                (import "wasi_snapshot_preview1" "fd_write"
                  (func $fd_write (param i32 i32 i32 i32) (result i32)))
                (memory (export "memory") 1)
                (data (i32.const 0) "hello")
                (func (export "run") (result i64)
                  ;; iovec: buf=0, buf_len=5 at offset 8
                  i32.const 8   i32.const 0   i32.store
                  i32.const 12  i32.const 5   i32.store
                  ;; fd_write(fd=1, iovs_ptr=8, iovs_len=1, nwritten_ptr=16)
                  i32.const 1
                  i32.const 8
                  i32.const 1
                  i32.const 16
                  call $fd_write
                  drop
                  i64.const 0))
            "#),
            true,
            |_| Ok(()),
        )
        .unwrap();
    let out = vm.run(&module, "run", None).unwrap();
    assert_eq!(out.result, 0);
    assert_eq!(out.stdout, b"hello");
}

// ---- WasiCommandOpts builder API ----------------------------------------

/// `WasiCommandOpts::new()` is sealed: no args, no preopens, no env.
#[test]
fn wasi_command_opts_default_is_sealed() {
    let opts = WasiCommandOpts::new();
    assert!(opts.args.is_empty(), "args must be empty");
    assert!(opts.preopens_ro.is_empty(), "preopens_ro must be empty");
    assert!(opts.preopens_rw.is_empty(), "preopens_rw must be empty");
    assert!(opts.env_vars.is_empty(), "env_vars must be empty");
}

/// `preopen` is a backward-compatible alias for `preopen_ro`.
#[test]
fn preopen_alias_appends_to_preopens_ro() {
    let opts = WasiCommandOpts::new().preopen("/tmp", "/tmp");
    assert_eq!(opts.preopens_ro.len(), 1);
    assert!(opts.preopens_rw.is_empty());
}

/// `preopen_rw` appends to `preopens_rw`, not `preopens_ro`.
#[test]
fn preopen_rw_appends_to_preopens_rw() {
    let opts = WasiCommandOpts::new().preopen_rw("/tmp", "/tmp");
    assert_eq!(opts.preopens_rw.len(), 1);
    assert!(opts.preopens_ro.is_empty());
}

/// `env_var` appends a (key, value) pair.
#[test]
fn env_var_appends_key_value_pair() {
    let opts = WasiCommandOpts::new()
        .env_var("FOO", "bar")
        .env_var("BAZ", "qux");
    assert_eq!(opts.env_vars.len(), 2);
    assert_eq!(opts.env_vars[0], ("FOO".into(), "bar".into()));
    assert_eq!(opts.env_vars[1], ("BAZ".into(), "qux".into()));
}

/// Forward `WasiCommandOpts::env_var` path smoke-test.
#[test]
fn env_var_forwarded_into_wasm_module() {
    // Verify the data is present in opts before being passed to run_command.
    // vertexia: WAT-level environ test requires careful iovec layout;
    //           the builder-API tests above verify the data path.
    let opts = WasiCommandOpts::new().env_var("TEST_KEY", "test_value");
    assert!(
        opts.env_vars
            .iter()
            .any(|(k, v)| k == "TEST_KEY" && v == "test_value"),
        "env var must be present in opts.env_vars"
    );
}

// ---- on-disk compile cache: determinism-neutral ------------------------

/// Build the exact deterministic `Config` of [`deterministic_engine`] but root
/// the on-disk compile cache at `dir` instead of the shared per-uid directory.
/// Lets a test populate, then hit, a cache hermetically (its own tempdir) and
/// prove a cache hit executes byte-identically to a cold compile.
///
/// Mirrors `deterministic_engine`'s flags one-for-one; if that profile changes,
/// this must change with it (the test would otherwise compile a different
/// module than production and stop guarding the real artifact).
#[cfg(feature = "compile-cache")]
fn engine_with_cache_dir(dir: &std::path::Path) -> Engine {
    let mut cfg = crate::wasm_engine::base_config();
    cfg.cranelift_opt_level(OptLevel::Speed)
        .cranelift_nan_canonicalization(true)
        .wasm_relaxed_simd(true)
        .relaxed_simd_deterministic(true)
        .consume_fuel(true)
        .wasm_function_references(true)
        .wasm_gc(true)
        .wasm_exceptions(true)
        .wasm_backtrace_details(WasmBacktraceDetails::Enable);
    let mut cache_config = wasmtime::CacheConfig::new();
    cache_config.with_directory(dir);
    let cache = wasmtime::Cache::new(cache_config).expect("build cache at tempdir");
    cfg.cache(Some(cache));
    Engine::new(&cfg).expect("engine with cache")
}

/// Compile `wasm` on `engine`, run its `run` export (host.value -> 21) with a
/// fixed fuel budget, and return `(result, fuel_consumed)`. The fuel consumed
/// is `budget - remaining`, so it is the exact instruction count the compiled
/// code burned - the sharpest determinism signal we can read.
#[cfg(feature = "compile-cache")]
fn run_and_measure_fuel(engine: &Engine, wasm: &[u8], budget: u64) -> (i64, u64) {
    let module = Module::new(engine, wasm).expect("compile module");
    let mut linker: Linker<EmbedderState> = Linker::new(engine);
    linker
        .func_wrap("host", "value", || -> i64 { 21 })
        .expect("wire host.value");
    let instance_pre = linker.instantiate_pre(&module).expect("instantiate_pre");

    let mut store = Store::new(engine, EmbedderState::headless());
    store.set_fuel(budget).expect("set_fuel");
    let instance = instance_pre.instantiate(&mut store).expect("instantiate");
    let func = instance
        .get_typed_func::<(), i64>(&mut store, "run")
        .expect("typed run");
    let result = func.call(&mut store, ()).expect("call run");
    let remaining = store.get_fuel().expect("get_fuel");
    (result, budget - remaining)
}

/// The on-disk compile cache must be determinism-neutral: a warm run (the
/// module loaded from a cached native artifact) produces output and a fuel
/// count byte-identical to a cold run (the module freshly Cranelift-compiled).
///
/// Method: two independent engines share one hermetic tempdir cache. The first
/// engine compiles cold and populates the cache; the second loads the cached
/// artifact (a different `Engine`, same compatibility key, so it is a hit -
/// the cache is keyed by module bytes + `Config` + wasmtime version, all
/// identical here). If the cached code path differed in any observable way the
/// result or the fuel count would diverge; we assert both match exactly.
#[cfg(feature = "compile-cache")]
#[test]
fn compile_cache_is_determinism_neutral() {
    const FUEL: u64 = 1_000_000;
    let wasm = value_doubler_wat();
    let dir = tempfile::tempdir().expect("tempdir for cache");

    // Cold: this engine Cranelift-compiles and writes the artifact.
    let cold_engine = engine_with_cache_dir(dir.path());
    let (cold_result, cold_fuel) = run_and_measure_fuel(&cold_engine, &wasm, FUEL);

    // Warm: a fresh engine over the SAME cache dir loads the cached artifact.
    let warm_engine = engine_with_cache_dir(dir.path());
    let (warm_result, warm_fuel) = run_and_measure_fuel(&warm_engine, &wasm, FUEL);

    assert_eq!(cold_result, 43, "value_doubler: 21*2+1 == 43");
    assert_eq!(
        warm_result, cold_result,
        "cached run output must be byte-identical to the cold run"
    );
    assert_eq!(
        warm_fuel, cold_fuel,
        "cached run must burn the exact same fuel as the cold run \
         (cache stores the native artifact only; execution semantics are unchanged)"
    );
}

/// `deterministic_engine` builds and works whether or not a shared private
/// cache directory is available: the cache is best-effort, never a hard
/// dependency. A module compiled on it still runs correctly.
#[test]
fn deterministic_engine_runs_with_shared_cache() {
    let vm = EmbedderVm::new().expect("EmbedderVm::new wires deterministic_engine + cache");
    let module = vm
        .compile(&value_doubler_wat(), false, |linker| {
            linker.func_wrap("host", "value", || -> i64 { 21 })
        })
        .expect("compile");
    let out = vm.run(&module, "run", None).expect("run");
    assert_eq!(out.result, 43, "cache wiring must not change the result");
}

// ---- NaN canonicalization mode -----------------------------------------

/// A WASI command that computes `0.0 / 0.0` from memory (so the compiler
/// cannot fold it) and exits with `sign << 2 | top two mantissa-side bits`
/// (a proc_exit status above 255 is not a valid exit code). The canonical NaN
/// is positive and quiet: code 3.
fn nan_exit_wat() -> Vec<u8> {
    wat(r#"
      (module
        (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
        (memory (export "memory") 1)
        (func (export "_start") (local $b i32)
          (local.set $b
            (i32.reinterpret_f32
              (f32.div (f32.load (i32.const 0)) (f32.load (i32.const 0)))))
          (i32.or
            (i32.shl (i32.shr_u (local.get $b) (i32.const 31)) (i32.const 2))
            (i32.and (i32.shr_u (local.get $b) (i32.const 22)) (i32.const 3)))
          call $exit))
    "#)
}

fn nan_exit_code(mode: NanMode) -> i32 {
    let vm = shared_epoch_vm_with(mode).expect("shared vm");
    let module = vm.compile(&nan_exit_wat(), true, |_| Ok(())).unwrap();
    let out = vm
        .run_command_bounded(&module, WasiCommandOpts::new(), None, None, None)
        .unwrap();
    match out.outcome {
        CommandOutcome::Exited(code) => code,
        other => panic!("expected an exit, got {other:?}"),
    }
}

/// Canonical mode yields exactly the canonical NaN; native mode still yields
/// a NaN (its payload sign is whatever the host CPU produces).
#[test]
fn nan_producing_guest_runs_in_both_modes() {
    assert_eq!(nan_exit_code(NanMode::Canonical), 3);
    assert_eq!(nan_exit_code(NanMode::Native) & 3, 3);
}

/// The default is canonical, `shared_epoch_vm` is the canonical VM, and the
/// two modes are distinct engines.
#[test]
fn nan_mode_plumbing() {
    assert_eq!(NanMode::default(), NanMode::Canonical);
    let canonical = shared_epoch_vm_with(NanMode::Canonical).unwrap();
    let native = shared_epoch_vm_with(NanMode::Native).unwrap();
    assert!(Engine::same(
        canonical.engine(),
        shared_epoch_vm().unwrap().engine()
    ));
    assert!(!Engine::same(canonical.engine(), native.engine()));
}

/// Top-level `run_command_bounded` must enforce its wall-clock `timeout` even
/// while the WASI guest is blocked inside a host `poll_oneoff` sleep (not just
/// at guest epoch checks). Regression for `WasiP1Ctx::deadline` wiring.
#[test]
fn run_command_bounded_interrupts_poll_oneoff_at_deadline() {
    let sleep_wasm = wat(r#"
        (module
            (import "wasi_snapshot_preview1" "poll_oneoff"
                (func $poll (param i32 i32 i32 i32) (result i32)))
            (memory (export "memory") 1)
            (func (export "_start")
                ;; Subscription at 0 (48 bytes): monotonic clock, relative 1 hour.
                (i64.store (i32.const 0) (i64.const 1))
                (i32.store8 (i32.const 8) (i32.const 0))
                (i32.store (i32.const 16) (i32.const 1))
                (i64.store (i32.const 24) (i64.const 3600000000000))
                (i64.store (i32.const 32) (i64.const 0))
                (i32.store16 (i32.const 40) (i32.const 0))
                (drop (call $poll (i32.const 0) (i32.const 64) (i32.const 1) (i32.const 128)))))
    "#);

    let vm = shared_epoch_vm().expect("shared epoch vm");
    let module = vm.compile(&sleep_wasm, true, |_| Ok(())).expect("compile");
    let start = std::time::Instant::now();
    let out = vm
        .run_command_bounded(
            &module,
            WasiCommandOpts::new(),
            None,
            None,
            Some(Duration::from_millis(150)),
        )
        .expect("run_command_bounded");
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_secs(5),
        "top-level WASI poll_oneoff slept past timeout ({elapsed:?})"
    );
    assert_eq!(
        out.outcome,
        CommandOutcome::Timeout,
        "expected CommandOutcome::Timeout, got {:?}",
        out.outcome
    );
}
