// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 vertexclique
// Licensed under the Business Source License 1.1.
// Change Date: 10 years after this version's release. Change License: Apache-2.0.

//! Generic, embedder-driven Wasm VM - sealed and deterministic.
//!
//! Provides [`EmbedderVm`] for running arbitrary Wasm modules whose host
//! imports are supplied by the caller as Rust closures at build time. This
//! path is entirely independent of the Javy/QuickJS plugin machinery; it
//! never touches `host_imports`, `HostState`, or the 189-import linker.
//!
//! ## Design
//!
//! * One `Engine` per `EmbedderVm`, configured with the deterministic
//!   profile (NaN canonicalization by default, relaxed-SIMD determinism, threads and
//!   shared memory off). See [`deterministic_engine`].
//! * One `Arc<InstancePre<EmbedderState>>` per compiled module, built once by
//!   [`EmbedderVm::compile`]. Per-call cost is a fresh `Store::new` plus
//!   `instance_pre.instantiate` - no linker re-walk, no import re-typecheck.
//!   This is the same caching pattern the Javy path uses for its plugin.
//! * Host imports are wired once, at `compile` time, via a callback
//!   `FnOnce(&mut EmbedderLinker) -> Result<()>`. [`EmbedderLinker`] is a
//!   public newtype over the internal `Linker<EmbedderState>` so callers
//!   define imports without knowing the store data type.
//! * Fuel bounds every run's instruction budget, deterministically. A
//!   caller that also needs a wall-clock bound (a real preemption, not just
//!   an instruction count) uses [`shared_epoch_vm`]: one process-wide engine
//!   with wasmtime epoch interruption enabled, paired with exactly one
//!   ticker thread for the process's lifetime - never a thread per call.
//!   The plain [`deterministic_engine`] (used by every other call site in
//!   this crate) has epoch interruption off, unchanged.
//! * Returns the i64 result of a named export plus any bytes the module
//!   wrote to stdout via WASI (optional WASI must be opted in per compile).
//!
//! ## Thread safety
//!
//! `Engine`, `Module`, and `InstancePre<EmbedderState>` are all
//! `Send + Sync`. Each `run` call builds a fresh `Store<EmbedderState>`, so
//! concurrent calls never share mutable state. `EmbedderVm` is `Send + Sync`.

use crate::emscripten_fs::InMemFs;
use crate::emscripten_sidemodule::SideModuleRegistry;
#[cfg(feature = "compile-cache")]
use afterburner_core::ab_event;
#[cfg(feature = "compile-cache")]
use afterburner_core::log::Level;
use afterburner_core::{AfterburnerError, Result};
use afterburner_wasi_host::p1::{WasiP1Ctx, add_to_linker_sync};
use afterburner_wasi_host::p2::pipe::{MemoryInputPipe, MemoryOutputPipe};
use afterburner_wasi_host::{FsPerms, I32Exit, WasiCtxBuilder};
use std::path::PathBuf; // also used by WasiCommandOpts and EmbedderState::rw_preopens
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use wasmtime::{
    Config, Engine, InstancePre, Linker, Module, OptLevel, Store, Trap, WasmBacktraceDetails,
};

// ---- deterministic engine config -----------------------------------------

/// Fuel budget used when the caller passes `None` to [`EmbedderVm::run`].
/// Generous enough for unit tests; production callers supply their own bound.
const DEFAULT_FUEL: u64 = 100_000_000;

// ---- WASI command options ---------------------------------------------------

/// Options for running a WASI command module via [`EmbedderVm::run_command`].
///
/// A WASI command module exports `_start` (signature `() -> ()`). It receives
/// its arguments through `args_get` and its filesystem through preopened
/// directories. `WasiCommandOpts` encapsulates all of these plus optional
/// environment variable grants.
///
/// ## Sandbox posture
///
/// By default (`WasiCommandOpts::new()`) no preopens are added and no env
/// vars are forwarded - the module runs sealed: pure compute over stdin/args.
/// Callers explicitly opt in to each capability.
///
/// ## Example
///
/// ```no_run
/// use afterburner_wasi::embedder_vm::WasiCommandOpts;
///
/// let opts = WasiCommandOpts::new()
///     .args(["python", "-c", "print('hello from CPython')"])
///     .preopen_ro("/tmp/stdlib", "/usr/lib/python3.12");
/// ```
#[derive(Debug, Default, Clone)]
pub struct WasiCommandOpts {
    /// argv passed to the module via `args_get` / `args_sizes_get`.
    /// The first element is conventionally the program name (`argv[0]`).
    pub args: Vec<String>,
    /// Read-only preopens: (host_path, guest_path). Added with
    /// `FsPerms::ReadOnly`.
    pub preopens_ro: Vec<(PathBuf, String)>,
    /// Read-write preopens: (host_path, guest_path). Added with
    /// `FsPerms::ReadWrite`.
    pub preopens_rw: Vec<(PathBuf, String)>,
    /// Environment variables forwarded as `(key, value)` pairs.
    pub env_vars: Vec<(String, String)>,
    /// Bytes available to the module on stdin (fd 0). `None` (the default)
    /// leaves stdin closed, exactly as before this field existed. Callers
    /// that pipe a request into a WASI command (a one-shot frame protocol
    /// over stdin/stdout) set this instead
    /// of relying on a preopen, which would grant filesystem access this
    /// module's own manifold may not.
    pub stdin: Option<Vec<u8>>,
    /// Linear-memory cap in bytes. `None` (the default) applies no cap,
    /// exactly as before this field existed. `Some(limit)` fails a
    /// `memory.grow` past `limit` inside the guest (an ordinary allocation
    /// failure the guest's own allocator observes), never a trap of the
    /// whole store.
    pub max_memory_bytes: Option<usize>,
}

impl WasiCommandOpts {
    /// Create empty options (no args, no preopens, no env). Sealed posture.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the argument list. Replaces any previously set args.
    /// The first element should be the program name (`argv[0]`).
    pub fn args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.args = args.into_iter().map(Into::into).collect();
        self
    }

    /// Add a read-only preopened directory. `host_path` must exist on the
    /// host; `guest_path` is the path the module sees. The module can list
    /// and read files but not create or write them.
    pub fn preopen_ro(
        mut self,
        host_path: impl Into<PathBuf>,
        guest_path: impl Into<String>,
    ) -> Self {
        self.preopens_ro.push((host_path.into(), guest_path.into()));
        self
    }

    /// Backward-compatible alias: calls [`preopen_ro`][Self::preopen_ro].
    pub fn preopen(self, host_path: impl Into<PathBuf>, guest_path: impl Into<String>) -> Self {
        self.preopen_ro(host_path, guest_path)
    }

    /// Add a read-write preopened directory. The module can create, read,
    /// and write files under this path.
    pub fn preopen_rw(
        mut self,
        host_path: impl Into<PathBuf>,
        guest_path: impl Into<String>,
    ) -> Self {
        self.preopens_rw.push((host_path.into(), guest_path.into()));
        self
    }

    /// Forward an environment variable into the module's WASI env.
    /// Repeatable; each call appends one `(key, value)` pair.
    pub fn env_var(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.env_vars.push((key.into(), value.into()));
        self
    }

    /// Make `bytes` available on the module's stdin (fd 0). The module
    /// sees EOF after the last byte; a module that never reads stdin is
    /// unaffected.
    pub fn stdin(mut self, bytes: impl Into<Vec<u8>>) -> Self {
        self.stdin = Some(bytes.into());
        self
    }

    /// Cap the module's linear memory at `bytes`. See
    /// [`WasiCommandOpts::max_memory_bytes`]'s own doc for the failure mode.
    pub fn max_memory_bytes(mut self, bytes: usize) -> Self {
        self.max_memory_bytes = Some(bytes);
        self
    }
}

/// Build a Wasmtime `Engine` configured for determinism and fuel metering.
///
/// Profile (all flags are deterministic-profile defaults):
///
/// * `cranelift_nan_canonicalization(true)` - NaN payloads are canonicalized
///   so floating-point results are identical across host CPUs that produce
///   different NaN bit patterns. This is the default; an embedder that
///   values float throughput over cross-CPU NaN-payload identity opts out
///   per engine with [`NanMode::Native`] (see [`shared_epoch_vm_with`]).
///   Canonicalization costs a compare-and-select after every float
///   operation, which dominates float-heavy inner loops (an f32 matrix
///   multiply measured about twice as slow with it on). Native mode only
///   changes the payload bits of a NaN result (sign and mantissa bits the
///   host CPU chooses); non-NaN results and trapping behaviour are
///   identical in both modes, and a guest that never inspects NaN bits
///   cannot tell the modes apart.
/// * `relaxed_simd_deterministic(true)` - relaxed-SIMD instructions choose
///   the single deterministic result instead of the host-preferred one. This
///   keeps SIMD output byte-identical across micro-architectures.
/// * `wasm_threads(false)` - shared-memory multi-threading disabled; modules
///   using `shared` memories or `wait`/`notify` fail at compile time. No
///   shared mutable state can leak between runs.
/// * `consume_fuel(true)` - every run is bounded by an instruction budget
///   supplied by the caller. An infinite loop surfaces as
///   `AfterburnerError::FuelExhausted` rather than a hung thread.
/// * Pooling is intentionally omitted: the generic path hosts short-lived
///   modules with embedder-supplied imports, not the long-lived plugin, and
///   pooling is worth the configuration cost only for the plugin's large
///   linear-memory image. Epoch interruption is a separate opt-in - see
///   [`deterministic_engine_with_epoch`] and [`shared_epoch_vm`] - not part
///   of this profile, so every existing caller of this function keeps
///   exactly the fuel-only bound it has always had.
///
/// ## On-disk compile cache (determinism-neutral)
///
/// Wasmtime's built-in compilation cache ([`Config::cache`]) is installed
/// rooted at the owner-only `wasm_engine::private_cache_dir`. The
/// first compile of a runtime module (the ~25-34 MiB CRuby / Pyodide wasm, or
/// any numpy `.so` side module) runs Cranelift and writes the native artifact;
/// every later compile of byte-identical input reuses it and skips Cranelift,
/// turning the multi-second cold compile into a near-instant load. So a repeat
/// `burn run x.rb` / `x.py` pays the compile once, not every run.
///
/// This changes nothing about execution. The cache is keyed by the module
/// bytes **plus this exact `Config` plus the wasmtime version** (wasmtime folds
/// all three into the entry key), so any change to a deterministic flag above,
/// or a wasmtime bump, lands on a fresh key and the old entry is simply never
/// read - no manual invalidation. The stored artifact is the same native code
/// Cranelift would emit cold; NaN canonicalization, threads-off, relaxed-SIMD
/// determinism, and fuel metering are all inputs to the key, not things the
/// cache can alter. A warm run is therefore byte-identical (output and fuel) to
/// a cold one. Cache init failure is downgraded to a warning and the engine
/// runs without it - the cache is an optimisation, never a correctness
/// dependency, and never a determinism one.
pub fn deterministic_engine() -> Result<Engine> {
    let mut cfg = deterministic_config(NanMode::Canonical);
    // On-disk compile cache (see the doc above). Added strictly after the
    // deterministic flags so they are part of the cache key, never altered by
    // it. Mirrors `wasm_engine::build_engine`'s wiring; failure is a warning,
    // the engine runs cache-less rather than failing the run.
    install_compile_cache(&mut cfg);
    Engine::new(&cfg).map_err(|e| AfterburnerError::Engine(format!("embedder engine: {e}")))
}

/// Whether the engine canonicalizes NaN payloads. See the
/// `cranelift_nan_canonicalization` item in [`deterministic_engine`] for what
/// each mode trades.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum NanMode {
    /// Every NaN result is rewritten to the canonical NaN, so results are
    /// bit-identical across host CPUs. The default.
    #[default]
    Canonical,
    /// NaN results keep whatever payload the host CPU produced. Faster on
    /// float-heavy code; a NaN's payload bits may differ across CPU
    /// architectures.
    Native,
}

/// Like [`deterministic_engine`], but with wasmtime epoch interruption
/// enabled (`Config::epoch_interruption(true)`) so a `Store` built against
/// this engine can be given a real wall-clock deadline via
/// `Store::set_epoch_deadline`, checked and enforced by whatever thread
/// calls [`Engine::increment_epoch`] on it - a genuine preemption bound, not
/// just an instruction-count one. Nothing on this engine increments its own
/// epoch; pair it with a ticker (see [`shared_epoch_vm`], which does exactly
/// that once for the whole process rather than per call).
///
/// Identical to [`deterministic_engine`] in every other respect - same
/// determinism profile, same fuel metering, same compile cache (keyed
/// separately, since the flag difference changes the cache key, exactly as
/// the doc above describes for any deterministic-flag change).
pub fn deterministic_engine_with_epoch() -> Result<Engine> {
    deterministic_engine_with_epoch_nan(NanMode::Canonical)
}

/// [`deterministic_engine_with_epoch`] with an explicit [`NanMode`].
pub fn deterministic_engine_with_epoch_nan(nan: NanMode) -> Result<Engine> {
    let mut cfg = deterministic_config(nan);
    cfg.epoch_interruption(true);
    install_compile_cache(&mut cfg);
    Engine::new(&cfg).map_err(|e| AfterburnerError::Engine(format!("embedder engine (epoch): {e}")))
}

/// The deterministic profile shared by [`deterministic_engine`] and
/// [`deterministic_engine_with_epoch`], so the two configs can only ever
/// differ on the one flag (`epoch_interruption`) that the epoch variant
/// adds - never drift apart on anything else. `nan` is the one deliberate
/// per-engine knob.
fn deterministic_config(nan: NanMode) -> Config {
    let mut cfg = crate::wasm_engine::base_config();
    cfg.cranelift_opt_level(OptLevel::Speed)
        .cranelift_nan_canonicalization(nan == NanMode::Canonical)
        // Keep relaxed-SIMD enabled but force deterministic semantics so
        // modules that use relaxed-SIMD instructions produce identical output
        // across host micro-architectures (AVX-512 vs SSE4, Neon variants, etc).
        .wasm_relaxed_simd(true)
        .relaxed_simd_deterministic(true)
        // Threads + shared memory allow cross-instance communication that
        // breaks determinism. Wasmtime's `threads` Cargo feature is disabled at
        // compile time, so any module that declares a shared memory or uses
        // thread atomics fails at compile time without linking the threads
        // runtime.
        // Fuel metering: every Wasm instruction decrements a per-Store
        // counter. When the counter reaches zero the next instruction traps
        // with `OutOfFuel`.
        .consume_fuel(true)
        // Enable the new (exnref/try_table) exceptions proposal plus the
        // function-references and GC proposals that it depends on. This lets
        // Cranelift compile modules translated from legacy-EH via
        // `wasm-opt --translate-to-exnref`.
        .wasm_function_references(true)
        .wasm_gc(true)
        .wasm_exceptions(true)
        // Always capture Wasm backtraces so the probe can print trap frames.
        .wasm_backtrace_details(WasmBacktraceDetails::Enable);
    cfg
}

/// Tick period for [`shared_epoch_vm`]'s ticker thread, in milliseconds -
/// the minimum granularity a `timeout` can be honored at (a shorter request
/// rounds up to one tick). Reuses `crate::chamber::TICK_PERIOD_MS` so every
/// epoch-driven bound in this crate (the plugin combustor's per-call
/// timeout, and this one) shares one constant instead of two that could
/// silently drift apart.
///
/// Precision: a store created while the ticker is overdue has that backlog
/// added to its deadline, so a `timeout` fires no earlier than one period
/// before its time and no later than one late ticker wake after it.
pub const EPOCH_TICK_PERIOD_MS: u64 = crate::chamber::TICK_PERIOD_MS;

/// A process-wide [`EmbedderVm`] whose engine has epoch interruption
/// enabled ([`deterministic_engine_with_epoch`]), paired with exactly one
/// background ticker thread that advances the epoch by one per whole
/// [`EPOCH_TICK_PERIOD_MS`] elapsed, catching up after a late wake, for
/// as long as the process runs. A run's `timeout` fires no earlier than one
/// period before its time and no later than one late ticker wake after it:
/// the VM carries the ticker's clock, and a store created while the ticker
/// is overdue has the backlog added to its deadline.
///
/// Built and the ticker spawned lazily, the first time any caller needs a
/// wall-clock bound (a `timeout`) on a run - never per call. A fresh
/// `Engine` per call would mean a fresh compile-cache key and, if a ticker
/// were spawned alongside it, a fresh thread per call: exactly the
/// per-call cost a caller-facing timeout must not impose. One engine, one
/// ticker, shared by every timeout-bearing call for the rest of the
/// process's life.
///
/// # Errors
///
/// `Err` only if building the epoch-enabled engine or spawning the ticker
/// thread fails. That failure is cached (a `OnceLock` cannot store `Err`
/// and retry, so the first outcome - success or failure - is reused by
/// every later caller): `Engine::new` and `thread::spawn` failing are not
/// transient conditions in practice, so caching the failure never turns a
/// one-time hiccup into a permanent outage that a retry would have cleared.
pub fn shared_epoch_vm() -> Result<&'static EmbedderVm> {
    shared_epoch_vm_with(NanMode::Canonical)
}

/// [`shared_epoch_vm`] for a chosen [`NanMode`]: one process-wide VM and one
/// ticker thread per mode, built lazily on first use of that mode. A process
/// that only ever asks for one mode never builds the other (no second
/// engine, no second ticker). The two modes compile under different
/// compile-cache keys, so a module compiled in one is not reused by the
/// other.
///
/// # Errors
///
/// As [`shared_epoch_vm`]; the first outcome per mode is cached.
pub fn shared_epoch_vm_with(nan: NanMode) -> Result<&'static EmbedderVm> {
    type Shared = OnceLock<std::result::Result<EmbedderVm, String>>;
    static CANONICAL: Shared = OnceLock::new();
    static NATIVE: Shared = OnceLock::new();
    let slot = match nan {
        NanMode::Canonical => &CANONICAL,
        NanMode::Native => &NATIVE,
    };
    let once = slot.get_or_init(|| {
        let engine = deterministic_engine_with_epoch_nan(nan).map_err(|e| e.to_string())?;
        let ticker_engine = engine.clone();
        let epoch_clock = Arc::new(crate::chamber::EpochClock::new(std::time::Instant::now()));
        let ticker_clock = Arc::clone(&epoch_clock);
        afterburner_core::threads::spawn(
            afterburner_core::threads::ThreadKind::Background,
            0,
            "afterburner-embedder-epoch-ticker".into(),
            move || {
                crate::chamber::run_epoch_ticker(
                    std::slice::from_ref(&ticker_engine),
                    ticker_clock,
                    || true,
                )
            },
        )
        .map_err(|e| format!("spawning epoch ticker: {e}"))?;
        Ok(EmbedderVm {
            engine,
            epoch_clock: Some(epoch_clock),
        })
    });
    once.as_ref()
        .map_err(|msg| AfterburnerError::Engine(msg.clone()))
}

/// Install wasmtime's on-disk compilation cache on `cfg`, rooted at the
/// owner-only [`crate::wasm_engine::private_cache_dir`].
///
/// Best-effort: if no private cache directory is available, or the cache fails
/// to initialise, the engine simply compiles cold every time. The cache is an
/// optimisation, never a correctness or determinism dependency, so every
/// failure path is a warning, not an error. Sharing `private_cache_dir` keeps
/// one owner-only cache root for the whole crate (the plugin `.cwasm` cache
/// uses the same directory).
#[cfg(feature = "compile-cache")]
fn install_compile_cache(cfg: &mut Config) {
    let Some(dir) = crate::wasm_engine::private_cache_dir() else {
        ab_event!(
            Level::Debug,
            "embedder.compile_cache_disabled",
            "reason" => "no private cache directory",
        );
        return;
    };
    let mut cache_config = wasmtime::CacheConfig::new();
    cache_config.with_directory(&dir);
    match wasmtime::Cache::new(cache_config) {
        Ok(cache) => {
            cfg.cache(Some(cache));
        }
        Err(e) => ab_event!(
            Level::Warn,
            "embedder.compile_cache_disabled",
            "dir" => dir.display().to_string(),
            "error" => e.to_string(),
        ),
    }
}

#[cfg(not(feature = "compile-cache"))]
fn install_compile_cache(_cfg: &mut Config) {}

// ---- entropy source ---------------------------------------------------------

/// Controls whether randomness shims (`getentropy`, `random_get`) produce
/// deterministic output (sealed / frozen runs) or real OS entropy (live-net runs).
///
/// ## Why two modes
///
/// Sealed execution is deterministic by design: re-running the same source
/// over the same inputs must produce byte-identical results. Deterministic
/// entropy is required for that property.
///
/// Live-net runs involve real sockets and real TLS. TLS handshakes need real
/// cryptographic randomness for session keys; a constant fill breaks or insecures
/// the handshake. Setting `RealOs` provides that without touching the sealed path.
///
/// ## Default
///
/// Defaults to `Deterministic` so every new `EmbedderState` is sealed unless the
/// caller explicitly opts in to live entropy.
#[derive(Copy, Clone, PartialEq, Eq, Default, Debug)]
pub enum EntropySource {
    /// Fixed fill / fixed-seed PRNG - deterministic across re-runs. This is
    /// the ONLY mode for sealed runs; changing it would break the honesty fence.
    #[default]
    Deterministic,
    /// Real OS entropy via `getrandom`. Used by the live-net (daemon) Python path
    /// where TLS requires cryptographically random nonces. Live runs are already
    /// non-deterministic (real sockets, real clock), so real entropy is consistent.
    RealOs,
}

// ---- internal store-data type ------------------------------------------------

/// One preopened directory the WASI-command capture variant advertises to the
/// guest through the shadowed `fd_prestat_get` / `fd_prestat_dir_name`.
///
/// `host_path` is the switch between the two capture modes: `Some(root)` is a
/// **host-backed** preopen (a real `std::fs` directory the guest reads and
/// writes through the `*_host` passthrough ops); `None` is a **sealed**
/// in-memory preopen (increment 1: the fd-3 root of the [`InMemFs`], used by
/// the WAT conformance path). There is no global mode flag: the per-fd switch
/// is whether the guest path resolves to a host-backed preopen.
#[derive(Debug, Clone)]
pub struct Preopen {
    /// The fd number this preopen occupies (3, 4, 5, ... contiguously).
    pub fd: i32,
    /// The guest-visible absolute path (e.g. `/usr`, `/pkg`, `/`).
    pub guest_path: String,
    /// The host directory backing it, or `None` for a sealed in-memory preopen.
    pub host_path: Option<PathBuf>,
    /// Whether writes are permitted under this preopen (a read-only stdlib
    /// mount is `false`; a `/work` or `/pkg` mount is `true`).
    pub writable: bool,
}

/// Per-call store state that parameterises the embedder linker and stores.
/// Exposed as `pub` so it can appear in the `IntoFunc` bound on
/// [`EmbedderLinker::func_wrap`]; external callers do not construct it.
pub struct EmbedderState {
    wasi: Option<WasiStateInner>,
    /// Linear memory imported as `env.memory` by Emscripten-compiled modules
    /// (e.g. `pyodide.asm.wasm`). Set after the store is created and the
    /// memory is defined via `wire_env_memory_and_table_in_store`. Custom
    /// `wasi_snapshot_preview1` shims use this handle instead of the standard
    /// wasmtime-wasi preview-1 accessor, which requires a `"memory"` *export*
    /// that Emscripten modules do not provide.
    pub pyodide_memory: Option<wasmtime::Memory>,
    /// Indirect function table imported as `env.__indirect_function_table` by
    /// Emscripten-compiled modules. Set by `wire_env_memory_and_table_in_store`.
    /// Used by `invoke_dispatch` to call funcrefs by table index without
    /// `caller.get_export`, which only works for module *exports* (not imports).
    pub pyodide_table: Option<wasmtime::Table>,
    /// The main module's mutable `env.__stack_pointer` global, captured by
    /// `wire_env_memory_and_table_in_store`. Retained for diagnostics and so a
    /// future change can unify the side and main stacks; the side modules use the
    /// separate [`Self::pyodide_side_stack_pointer`] today.
    pub pyodide_stack_pointer: Option<wasmtime::Global>,
    /// ONE mutable `env.__stack_pointer` shared by every loaded SIDE_MODULE.
    /// Created lazily by `pre_load_side_module` on the first side-module load and
    /// reused for all subsequent ones, so cross-module C calls between side
    /// modules (e.g. a Cython extension calling into numpy's `_multiarray_umath`)
    /// build and read C-stack argument frames at the same address. Without this
    /// each side module had its own stack pointer and they clobbered each other's
    /// frames, surfacing as the numpy.random `pool_size` default reading back as a
    /// stray numpy rodata pointer.
    pub pyodide_side_stack_pointer: Option<wasmtime::Global>,
    /// ONE shared exnref EH tag for C++ exceptions (`env.__cpp_exception`),
    /// created for the main interpreter module and reused by every side module
    /// so a C++ exception thrown in one module can be caught in another.
    /// Without this, exnref-translated `.so` files fail to instantiate with
    /// "unknown import: env::__cpp_exception has not been defined".
    pub pyodide_cpp_exception_tag: Option<wasmtime::Tag>,
    /// ONE shared exnref EH tag for C longjmp (`env.__c_longjmp`),
    /// created for the main interpreter module and reused by every side module.
    /// Required by side modules that use setjmp/longjmp across module boundaries.
    pub pyodide_c_longjmp_tag: Option<wasmtime::Tag>,
    /// Accumulated stdout bytes from custom WASI `fd_write` calls (fd 1/2).
    /// Appended by the `wasi_snapshot_preview1::fd_write` shim; read after
    /// `__wasm_call_ctors` returns.
    pub wasi_stdout: Vec<u8>,
    /// In-memory filesystem for Emscripten syscall shims. Holds the Python
    /// stdlib (mounted from `python_stdlib.zip`) and the current working
    /// directory state. Populated by `mount_zip_into_fs` before instantiation.
    pub fs: InMemFs,
    /// The last table index passed to `invoke_dispatch`. Set on every call so
    /// the probe can report which table slot was active when the trap fired.
    pub last_invoke_idx: u64,
    /// Exception pointer set by `__cxa_throw`. Read by `__cxa_find_matching_catch_*`
    /// to return the thrown object pointer to the C++ EH landing pad.
    pub cxa_thrown_ptr: i32,
    /// Running count of all `__cxa_throw` calls (caught + uncaught).
    pub cxa_throw_count: u32,
    /// Log of (count_at_throw, mangled_type_name) for every `__cxa_throw` call.
    /// Mangled name is read from `type_info_ptr + 4` in guest memory (wasm32 layout:
    /// `[vtable_ptr @0][name_ptr @4]`). Capped at 64 entries; older entries dropped.
    pub cxa_throw_log: Vec<(u32, String)>,
    /// Rolling log of the last 12 paths passed to `__syscall_openat` or
    /// `__syscall_stat64`. Used to identify which module CPython was looking for
    /// when the uncaught exception escaped.
    pub fs_path_log: std::collections::VecDeque<String>,
    /// Pre-loaded SIDE_MODULE instances (numpy `.so` files).
    /// Populated before Python runs; `_dlopen_js` looks handles up here.
    pub side_modules: SideModuleRegistry,
    /// The main (pyodide) wasm instance. Set after instantiation so that
    /// on-demand `_dlopen_js` loading can wire env.* imports of new side
    /// modules against both the main instance and already-loaded side modules.
    pub main_instance: Option<wasmtime::Instance>,
    /// Indirect-function-table slot indices freed by `ffi_closure_free_js`,
    /// reused by `ffi_closure_alloc_js` before growing the table. Mirrors
    /// Emscripten libffi's `freeTableIndexes` (see [`crate::emscripten_ffi`]): a
    /// closure's trampoline table slot is recycled, not leaked, so repeated
    /// ctypes closure alloc/free cycles do not grow the table without bound.
    /// A plain `Vec` is correct here: the store is single-threaded.
    pub ffi_free_slots: Vec<u32>,
    /// Raw TCP coordinator, populated when a daemon-mode caller wires network
    /// access for a Python run. `None` in sealed / no-network mode; the socket
    /// syscall shims deny with EPERM when absent.
    #[cfg(feature = "daemon")]
    pub daemon_net: Option<std::sync::Arc<crate::daemon_net::DaemonNet>>,
    /// Manifold (capability profile) for this run. Carried here so the socket
    /// syscall shims and the DNS shim can gate outbound calls without a second
    /// parameter channel. `None` in sealed mode; the shims treat absence as
    /// `Manifold::sealed()` (deny all).
    #[cfg(feature = "daemon")]
    pub manifold: Option<afterburner_core::Manifold>,
    /// Per-run socket state: synthetic fd allocation, fd->conn/server maps, and
    /// per-connection receive buffers. Populated lazily when the first socket
    /// syscall fires. Sealed / non-daemon runs leave this `None`.
    #[cfg(feature = "daemon")]
    pub socket_state: Option<Box<crate::emscripten_syscall::socket::SocketState>>,
    /// Process-isolated thread coordinator. Each `pthread_create` from guest code
    /// spawns a real runtime instance via this coordinator, reusing the same
    /// `WorkerEvent` machinery already used for JS `new Worker()`. `None` in sealed
    /// mode or when no thread grant is present; the pthread shims deny with EAGAIN
    /// when absent. Under the `daemon` feature only.
    #[cfg(feature = "daemon")]
    pub daemon_workers: Option<std::sync::Arc<crate::daemon_workers::DaemonWorkers>>,
    /// Shared-memory + kernel-futex coordinator. Backs `emscripten_futex_wait` /
    /// `emscripten_futex_wake` with real OS futex semantics so guest threads can
    /// synchronise without spinning. `None` in sealed mode. Under the `daemon`
    /// feature only.
    #[cfg(feature = "daemon")]
    pub daemon_sab: Option<std::sync::Arc<crate::daemon_sab::DaemonSab>>,
    /// Per-run process and pipe state: synthetic pipe-fd allocation, pipe buffers,
    /// and child pid tracking. Populated lazily when the first pipe/fork/spawn
    /// syscall fires. `None` in sealed / non-daemon runs; the process shims deny
    /// with EPERM when absent. Under the `daemon` feature only.
    #[cfg(feature = "daemon")]
    pub process_state: Option<Box<crate::emscripten_multiprocessing::ProcessState>>,
    /// UDP host coordinator for Python AF_INET SOCK_DGRAM sockets. Populated
    /// in daemon mode; `None` in sealed / non-network runs.
    #[cfg(feature = "daemon")]
    pub daemon_dgram_py: Option<std::sync::Arc<crate::daemon_dgram::DaemonDgram>>,
    /// Unix-domain socket coordinator for AF_UNIX sockets. Populated in daemon
    /// mode on Unix. `None` in sealed / non-network runs or on non-Unix hosts.
    #[cfg(all(feature = "daemon", unix))]
    pub daemon_unix: Option<std::sync::Arc<crate::daemon_unix::DaemonUnix>>,
    /// Read-write host-filesystem preopens for the Python runtime: a list of
    /// `(host_path, guest_path)` pairs, exactly as `WasiCommandOpts::preopens_rw`.
    /// A guest path under one of these preopens is routed to the real host FS
    /// instead of `InMemFs`. Empty by default (deny-by-default / sealed).
    pub rw_preopens: Vec<(PathBuf, String)>,
    /// Preopened directories the WASI-command capture variant advertises to the
    /// guest via `fd_prestat_get` / `fd_prestat_dir_name` (see [`Preopen`]).
    /// Empty on sealed / default runs (the stock wasmtime-wasi preopen path is
    /// used instead). Populated by [`EmbedderVm::run_command`] in capture mode:
    /// one in-memory root (`{fd:3, "/", host_path:None}`, increment 1) or the
    /// enumerated host-backed set (increment 2). The single source of truth the
    /// fs shadows resolve a guest path against (see [`Self::resolve_host_backed`]).
    pub fs_preopens: Vec<Preopen>,
    /// Controls whether the `getentropy` and `random_get` shims produce
    /// deterministic (sealed) or real OS (live-net) entropy. Defaults to
    /// `Deterministic`; set to `RealOs` for daemon runs that perform live TLS.
    pub entropy: EntropySource,
    /// Optional record/replay effect seam for a recording host (causarum).
    /// `None` on sealed / default runs, so the `__syscall_*` filesystem shims
    /// behave byte-identically (no per-call allocation, no path lookup). When
    /// `Some`, each instrumented filesystem handler offers a
    /// [`HostEffect`](afterburner_core::HostEffect) via
    /// [`on_host_call`](afterburner_core::HostContext::on_host_call) (a `Some`
    /// return replays recorded bytes without touching the FS) and reports the
    /// real op's byte-level result via
    /// [`record_host_effect`](afterburner_core::HostContext::record_host_effect).
    /// Set by the [`crate::pyodide_runner`] session/record path, never by the
    /// sealed run core.
    pub host_context: Option<Arc<dyn afterburner_core::HostContext>>,
    /// Per-call linear-memory cap, enforced by wasmtime on every
    /// `memory.grow` (a growth past the limit fails inside the guest,
    /// exactly like a real allocator refusing an allocation, rather than
    /// trapping the whole store). `TrackedLimits::default()` (the value
    /// [`WasiCommandOpts::max_memory_bytes`] being `None` produces) applies
    /// no cap, unchanged from before this field existed. Wired via
    /// `Store::limiter` in `EmbedderVm`'s own (private) `run_command_raw`
    /// only; the typed-export path ([`EmbedderVm::run`]) does not take a
    /// memory budget and leaves this at its default.
    pub limits: TrackedLimits,
}

/// Wraps `wasmtime::StoreLimits`, additionally recording whether any
/// `memory_growing` request was DENIED during the run - i.e. whether the
/// guest actually hit [`WasiCommandOpts::max_memory_bytes`].
///
/// `wasmtime::StoreLimits` itself denies the grow (the guest's own allocator
/// observes an ordinary allocation failure - see the field doc on
/// [`EmbedderState::limits`]) but keeps no history of having done so. This
/// flag is the ground-truth signal callers that need to tell "hit the memory
/// ceiling" apart from "trapped for an unrelated reason" (a genuine guest
/// bug) require, instead of guessing from the guest's own reaction to the
/// denial.
#[derive(Debug, Default)]
pub struct TrackedLimits {
    inner: wasmtime::StoreLimits,
    pub memory_limit_hit: bool,
}

impl TrackedLimits {
    /// `pub(crate)`: also used by [`crate::pyodide_runner`] to wire the same
    /// memory-limit mechanism onto its Emscripten store - one implementation
    /// of "cap linear memory and remember whether the cap was hit," shared
    /// across both guest ABIs this crate hosts.
    pub(crate) fn with_memory_size(limit: usize) -> Self {
        Self {
            inner: wasmtime::StoreLimitsBuilder::new()
                .memory_size(limit)
                .build(),
            memory_limit_hit: false,
        }
    }
}

impl wasmtime::ResourceLimiter for TrackedLimits {
    fn memory_growing(
        &mut self,
        current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        let allowed = self.inner.memory_growing(current, desired, maximum)?;
        if !allowed {
            self.memory_limit_hit = true;
        }
        Ok(allowed)
    }

    fn table_growing(
        &mut self,
        current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        self.inner.table_growing(current, desired, maximum)
    }
}

impl EmbedderState {
    /// Create a non-WASI state (no stdout capture, no WASI context).
    /// Used by host-import modules that need a store but no WASI.
    pub fn headless() -> Self {
        Self {
            wasi: None,
            pyodide_memory: None,
            pyodide_table: None,
            pyodide_stack_pointer: None,
            pyodide_side_stack_pointer: None,
            pyodide_cpp_exception_tag: None,
            pyodide_c_longjmp_tag: None,
            wasi_stdout: Vec::new(),
            fs: InMemFs::new(),
            last_invoke_idx: u64::MAX,
            cxa_thrown_ptr: 0,
            cxa_throw_count: 0,
            cxa_throw_log: Vec::new(),
            fs_path_log: std::collections::VecDeque::new(),
            side_modules: SideModuleRegistry::new(),
            main_instance: None,
            ffi_free_slots: Vec::new(),
            #[cfg(feature = "daemon")]
            daemon_net: None,
            #[cfg(feature = "daemon")]
            manifold: None,
            #[cfg(feature = "daemon")]
            socket_state: None,
            #[cfg(feature = "daemon")]
            daemon_workers: None,
            #[cfg(feature = "daemon")]
            daemon_sab: None,
            #[cfg(feature = "daemon")]
            process_state: None,
            #[cfg(feature = "daemon")]
            daemon_dgram_py: None,
            #[cfg(all(feature = "daemon", unix))]
            daemon_unix: None,
            rw_preopens: Vec::new(),
            fs_preopens: Vec::new(),
            entropy: EntropySource::Deterministic,
            host_context: None,
            limits: TrackedLimits::default(),
        }
    }

    /// Create a state suitable for the Emscripten/Pyodide boot path.
    ///
    /// Unlike `with_wasi` (which wires a real wasmtime-wasi preview-1 context
    /// requiring a `"memory"` export), this state pairs with the custom
    /// `wasi_snapshot_preview1` shims in [`crate::emscripten_wasi`] that read
    /// guest memory via the `env.memory` import handle stored in
    /// [`EmbedderState::pyodide_memory`].
    ///
    /// The in-memory filesystem is pre-opened with `/` at fd 3 so that WASI
    /// `fd_prestat_get`/`path_open` work for CPython's module loader. Call
    /// `store.data_mut().pyodide_memory = Some(mem)` immediately after
    /// `wire_env_memory_and_table_in_store` to activate the shims. Call
    /// `mount_zip_into_fs` to populate `store.data_mut().fs` with the Python
    /// stdlib before calling `__wasm_call_ctors`.
    pub fn for_emscripten() -> Self {
        Self {
            wasi: None,
            pyodide_memory: None,
            pyodide_table: None,
            pyodide_stack_pointer: None,
            pyodide_side_stack_pointer: None,
            pyodide_cpp_exception_tag: None,
            pyodide_c_longjmp_tag: None,
            wasi_stdout: Vec::new(),
            fs: InMemFs::new_with_root_preopen(),
            last_invoke_idx: u64::MAX,
            cxa_thrown_ptr: 0,
            cxa_throw_count: 0,
            cxa_throw_log: Vec::new(),
            fs_path_log: std::collections::VecDeque::new(),
            side_modules: SideModuleRegistry::new(),
            main_instance: None,
            ffi_free_slots: Vec::new(),
            #[cfg(feature = "daemon")]
            daemon_net: None,
            #[cfg(feature = "daemon")]
            manifold: None,
            #[cfg(feature = "daemon")]
            socket_state: None,
            #[cfg(feature = "daemon")]
            daemon_workers: None,
            #[cfg(feature = "daemon")]
            daemon_sab: None,
            #[cfg(feature = "daemon")]
            process_state: None,
            #[cfg(feature = "daemon")]
            daemon_dgram_py: None,
            #[cfg(all(feature = "daemon", unix))]
            daemon_unix: None,
            rw_preopens: Vec::new(),
            fs_preopens: Vec::new(),
            entropy: EntropySource::Deterministic,
            host_context: None,
            limits: TrackedLimits::default(),
        }
    }

    /// Create a WASI-enabled state with stdout captured to an in-memory pipe.
    ///
    /// Required when the store is used with a linker that wired
    /// `afterburner_wasi_host::p1::add_to_linker_sync`, such as ordinary WASI command
    /// modules. Not used for Emscripten modules that import rather than export
    /// their linear memory; use [`EmbedderState::for_emscripten`] instead.
    pub fn with_wasi() -> Self {
        let pipe = MemoryOutputPipe::new(4 * 1024 * 1024);
        let ctx = WasiCtxBuilder::new().stdout(pipe.clone()).build_p1();
        Self {
            wasi: Some(WasiStateInner { ctx, stdout: pipe }),
            pyodide_memory: None,
            pyodide_table: None,
            pyodide_stack_pointer: None,
            pyodide_side_stack_pointer: None,
            pyodide_cpp_exception_tag: None,
            pyodide_c_longjmp_tag: None,
            wasi_stdout: Vec::new(),
            fs: InMemFs::new(),
            last_invoke_idx: u64::MAX,
            cxa_thrown_ptr: 0,
            cxa_throw_count: 0,
            cxa_throw_log: Vec::new(),
            fs_path_log: std::collections::VecDeque::new(),
            side_modules: SideModuleRegistry::new(),
            main_instance: None,
            ffi_free_slots: Vec::new(),
            #[cfg(feature = "daemon")]
            daemon_net: None,
            #[cfg(feature = "daemon")]
            manifold: None,
            #[cfg(feature = "daemon")]
            socket_state: None,
            #[cfg(feature = "daemon")]
            daemon_workers: None,
            #[cfg(feature = "daemon")]
            daemon_sab: None,
            #[cfg(feature = "daemon")]
            process_state: None,
            #[cfg(feature = "daemon")]
            daemon_dgram_py: None,
            #[cfg(all(feature = "daemon", unix))]
            daemon_unix: None,
            rw_preopens: Vec::new(),
            fs_preopens: Vec::new(),
            entropy: EntropySource::Deterministic,
            host_context: None,
            limits: TrackedLimits::default(),
        }
    }

    /// Return a mutable reference to the WASI preview-1 context.
    ///
    /// Panics when called on a headless (non-WASI) state. Only call this
    /// from a linker accessor registered for a WASI-enabled store.
    pub fn wasi_ctx_mut(&mut self) -> &mut WasiP1Ctx {
        self.wasi
            .as_mut()
            .map(|w| &mut w.ctx)
            .unwrap_or_else(|| unreachable!("WASI accessor reached non-WASI store"))
    }

    /// Resolve a guest-absolute path to `(host_path, writable)` when it falls
    /// under a **host-backed** preopen ([`Preopen::host_path`] is `Some`), else
    /// `None`.
    ///
    /// This is the single per-fd switch that distinguishes the two capture
    /// modes for the fs shadows: a `Some` return routes the op to the real host
    /// filesystem (increment 2); a `None` return keeps it on the in-memory
    /// [`InMemFs`] (the sealed WAT path, increment 1). Preopens are matched in
    /// their advertised order (read-only stdlib mounts first, so a nested mount
    /// like `/pkg/vendor/gem` shadows the broader `/pkg`), reusing the tested
    /// [`InMemFs::resolve_to_host_path`] prefix/join logic so the host-path
    /// mapping is single-sourced.
    pub fn resolve_host_backed(&self, abs_guest: &str) -> Option<(PathBuf, bool)> {
        for p in &self.fs_preopens {
            let Some(root) = p.host_path.as_ref() else {
                continue;
            };
            let pair = (root.clone(), p.guest_path.clone());
            if let Some(host) =
                InMemFs::resolve_to_host_path(abs_guest, std::slice::from_ref(&pair))
            {
                return Some((host, p.writable));
            }
        }
        None
    }
}

struct WasiStateInner {
    ctx: WasiP1Ctx,
    stdout: MemoryOutputPipe,
}

// ---- public linker wrapper ---------------------------------------------------

/// Public handle to the Wasmtime linker used during [`EmbedderVm::compile`].
///
/// Passed to the embedder's `setup` callback so it can define host imports
/// via [`EmbedderLinker::func_wrap`] and other linker methods, without
/// needing to name the internal store-data type.
///
/// The full wasmtime `Linker<EmbedderState>` is exposed via
/// [`EmbedderLinker::inner_mut`] for callers that need lower-level control
/// (e.g. defining imports by name with custom types).
pub struct EmbedderLinker<'a> {
    inner: &'a mut Linker<EmbedderState>,
}

impl<'a> EmbedderLinker<'a> {
    /// Define a host function import. Delegates directly to
    /// [`wasmtime::Linker::func_wrap`]; any type that implements
    /// `wasmtime::WasmRet + wasmtime::WasmParams` is accepted.
    ///
    /// Returns an error (mapped to `AfterburnerError::Engine`) if the import
    /// is already defined or the type is incompatible.
    pub fn func_wrap<Params, Results, F>(&mut self, module: &str, name: &str, func: F) -> Result<()>
    where
        F: wasmtime::IntoFunc<EmbedderState, Params, Results>,
    {
        self.inner
            .func_wrap(module, name, func)
            .map(|_| ())
            .map_err(|e| {
                AfterburnerError::Engine(format!("embedder func_wrap `{module}::{name}`: {e}"))
            })
    }

    /// Direct access to the underlying `Linker<EmbedderState>` for callers
    /// that need to use methods not proxied by `EmbedderLinker` (e.g.
    /// `linker.define`, `linker.instance`, etc.).
    pub fn inner_mut(&mut self) -> &mut Linker<EmbedderState> {
        self.inner
    }
}

// ---- compiled module ---------------------------------------------------------

/// A compiled, self-contained Wasm module ready for repeated deterministic
/// execution. Produced by [`EmbedderVm::compile`]; the underlying native
/// code is shared across every [`EmbedderVm::run`] call.
///
/// `EmbedderModule` is `Send + Sync`: the `Arc<InstancePre<EmbedderState>>`
/// wraps a wasmtime type that is itself `Send + Sync`, and the engine is
/// cloned cheaply (reference-counted).
pub struct EmbedderModule {
    engine: Engine,
    // Shared compiled artifact. Per-call cost: one `Store::new` + one
    // `InstancePre::instantiate` - no linker re-walk, no import typecheck.
    instance_pre: Arc<InstancePre<EmbedderState>>,
    wasi: bool,
}

// Safety: wasmtime::InstancePre<T> is Send + Sync when T: Send.
// EmbedderState holds only owned types (WasiP1Ctx + MemoryOutputPipe), both Send.
// EmbedderModule holds only Arc + Engine (both Send + Sync) and bool.
// The auto-derive would work if wasmtime derived the bounds; we assert manually.
unsafe impl Send for EmbedderModule {}
unsafe impl Sync for EmbedderModule {}

// ---- output ------------------------------------------------------------------

/// Result of one [`EmbedderVm::run`] call.
#[derive(Debug, Clone)]
pub struct EmbedderRunOutput {
    /// The i64 value returned by the named export.
    pub result: i64,
    /// Bytes written to stdout (fd 1) during execution. Non-empty only when the
    /// module was compiled with `wasi: true` and actually wrote to stdout.
    pub stdout: Vec<u8>,
    /// Bytes written to stderr (fd 2) during execution. Captured for
    /// [`run_command`][EmbedderVm::run_command] (so a command module's
    /// diagnostics are not silently dropped); empty for [`run`][EmbedderVm::run]
    /// and for non-WASI modules.
    pub stderr: Vec<u8>,
    /// Wasmtime fuel actually consumed (the budget passed to `run`/
    /// `run_command` minus what `Store::get_fuel` reports remaining right
    /// after the call returns) -- host-side only, since a guest has no way
    /// to read its own Store's fuel meter.
    pub fuel_consumed: u64,
    /// Whether [`WasiCommandOpts::max_memory_bytes`] denied at least one
    /// `memory.grow` during the run (see [`TrackedLimits`]). Always `false`
    /// when no memory cap was configured, and always `false` for
    /// [`EmbedderVm::run`] (the typed-export path takes no memory budget).
    pub memory_limit_hit: bool,
}

/// Internal, unclassified result of [`EmbedderVm::run_command_raw`]: the
/// guest ran to completion or a trap, and everything it produced along the
/// way was captured, but nothing here has decided what `call_result` MEANS
/// yet. Shared by [`EmbedderVm::run_command`] / `run_command_with_host`
/// (which classify it into today's `Result<EmbedderRunOutput>`) and
/// [`EmbedderVm::run_command_bounded`] (which classifies it into
/// [`BoundedCommandOutput`] instead, keeping captured output on every path).
struct RawCommandOutput {
    call_result: wasmtime::Result<()>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    fuel_consumed: u64,
    memory_limit_hit: bool,
}

/// Classification of one [`EmbedderVm::run_command_bounded`] run. Unlike the
/// `Result<EmbedderRunOutput>` a plain [`EmbedderVm::run_command`] returns,
/// every case here is `Ok` - a bound firing is data, not a failure to run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommandOutcome {
    /// The guest ran to completion. `_start` returning normally is exit 0;
    /// `proc_exit(N)` (including `N = 0`) carries its own code.
    Exited(i32),
    /// The fuel budget passed to `run_command_bounded` was exhausted.
    OutOfFuel,
    /// The store's epoch deadline elapsed. `EmbedderVm`'s engine does not
    /// enable epoch interruption today (see [`deterministic_engine`]'s own
    /// doc comment), so this arm is currently unreachable from
    /// `run_command_bounded`; wired for when a caller-supplied host drives
    /// the epoch directly.
    Timeout,
    /// The guest trapped for any other reason (division by zero,
    /// unreachable, an indirect-call mismatch, memory-limit-triggered abort,
    /// ...). The string is wasmtime's trap message.
    Trapped(String),
}

/// Output of [`EmbedderVm::run_command_bounded`]: never discards captured
/// output on a bound, unlike `Result<EmbedderRunOutput>`'s `Err` channel.
#[derive(Debug, Clone)]
pub struct BoundedCommandOutput {
    pub outcome: CommandOutcome,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub fuel_consumed: u64,
    /// See [`EmbedderRunOutput::memory_limit_hit`].
    pub memory_limit_hit: bool,
}

// ---- VM ----------------------------------------------------------------------

/// Generic embedder-driven Wasm VM. Holds one `Engine` (shared across all
/// compiled modules from this VM) and exposes `compile` + `run`.
///
/// ## Example
///
/// ```no_run
/// use afterburner_wasi::embedder_vm::EmbedderVm;
///
/// let vm = EmbedderVm::new().unwrap();
/// let wat = br#"
///   (module
///     (import "host" "value" (func $v (result i64)))
///     (func (export "run") (result i64)
///       call $v
///       i64.const 2
///       i64.mul
///       i64.const 1
///       i64.add))
/// "#;
/// let module = vm.compile(wat, false, |linker| {
///     linker.func_wrap("host", "value", || -> i64 { 21 })
/// }).unwrap();
/// let out = vm.run(&module, "run", None).unwrap();
/// assert_eq!(out.result, 43);
/// ```
/// Cheap to clone: an `Engine` is itself a handle, so a clone shares the
/// same engine (and therefore the same epoch ticker and the same compile
/// cache) rather than building a second one. That is what lets a caller
/// take [`shared_epoch_vm`]'s process-wide VM by value.
#[derive(Clone)]
pub struct EmbedderVm {
    engine: Engine,
    /// The clock of this engine's own ticker; `None` for an engine nothing
    /// of ours ticks, which then has no backlog to add to a deadline.
    epoch_clock: Option<Arc<crate::chamber::EpochClock>>,
}

// EmbedderVm holds only a wasmtime::Engine and an Arc of atomics, both Send + Sync.
unsafe impl Send for EmbedderVm {}
unsafe impl Sync for EmbedderVm {}

impl EmbedderVm {
    /// Create a new VM with the deterministic engine profile.
    pub fn new() -> Result<Self> {
        Ok(Self {
            engine: deterministic_engine()?,
            epoch_clock: None,
        })
    }

    /// The clock of this VM's epoch ticker, for arming a store's deadline.
    pub(crate) fn epoch_clock(&self) -> Option<&crate::chamber::EpochClock> {
        self.epoch_clock.as_deref()
    }

    /// The wasmtime engine this VM compiles and runs on.
    ///
    /// Exposed so another runner in this crate can share one engine instead
    /// of building a second: `pyodide_runner` boots CPython on
    /// [`shared_epoch_vm`]'s engine, which is what gives the Python path a
    /// real wall-clock bound without a second ticker thread and without a
    /// second on-disk compile-cache key.
    pub fn engine(&self) -> &Engine {
        &self.engine
    }

    /// Compile `wasm` (raw `.wasm` bytes or WAT text) into a reusable
    /// [`EmbedderModule`].
    ///
    /// `wasi` - when `true`, a sealed WASI preview1 context is wired into
    /// every run, making `wasi_snapshot_preview1` imports available (stdout
    /// is captured; no filesystem, no env, no stdin). When `false`, any
    /// module that imports from `wasi_snapshot_preview1` fails to
    /// instantiate unless the `setup` callback supplies those imports itself.
    ///
    /// `setup` - a callback that receives an [`EmbedderLinker`] and may
    /// define any number of host imports via `linker.func_wrap`. Called once
    /// at compile time; the linker is not shared across calls. Any import
    /// left unsatisfied causes `AfterburnerError::Engine` when
    /// `instantiate_pre` runs (wasmtime names the missing import in the
    /// error). The callback returns `afterburner_core::Result<()>`.
    ///
    /// Content-identical bytes compiled twice produce two independent
    /// `EmbedderModule` values (no global cache at this layer). Callers
    /// that reuse a module across many calls should keep the
    /// `EmbedderModule` alive and call `run` on it repeatedly.
    pub fn compile<F>(&self, wasm: &[u8], wasi: bool, setup: F) -> Result<EmbedderModule>
    where
        F: FnOnce(&mut EmbedderLinker<'_>) -> Result<()>,
    {
        let module = Module::new(&self.engine, wasm)
            .map_err(|e| AfterburnerError::CompileFailed(format!("embedder compile: {e}")))?;

        let mut raw_linker: Linker<EmbedderState> = Linker::new(&self.engine);

        if wasi {
            // Invariant: this accessor is only registered when `wasi == true`;
            // every `run` call on such a module builds `EmbedderState::wasi = Some(...)`,
            // so `wasi.as_mut()` is always `Some` here.
            add_to_linker_sync(&mut raw_linker, |s| {
                s.wasi
                    .as_mut()
                    .map(|w| &mut w.ctx)
                    .unwrap_or_else(|| unreachable!("wasi accessor reached a non-WASI store"))
            })
            .map_err(|e| AfterburnerError::Engine(format!("embedder wasi linker: {e}")))?;
        }

        // Embedder-supplied imports wired after WASI so the callback can
        // override WASI definitions if needed (unusual but not forbidden).
        let mut linker_ref = EmbedderLinker {
            inner: &mut raw_linker,
        };
        setup(&mut linker_ref)?;

        let instance_pre = raw_linker
            .instantiate_pre(&module)
            .map_err(|e| AfterburnerError::Engine(format!("embedder instantiate_pre: {e}")))?;

        Ok(EmbedderModule {
            engine: self.engine.clone(),
            instance_pre: Arc::new(instance_pre),
            wasi,
        })
    }

    /// Execute the named export of `module`, returning its i64 result and
    /// any stdout bytes the module wrote.
    ///
    /// A fresh `Store` is created for every call so runs are fully isolated.
    /// The `InstancePre` inside `module` is shared (reference-counted), so
    /// repeated calls reuse the compiled native code without re-linking.
    ///
    /// `export` - the name of the exported function to call. It must accept
    /// no parameters and return exactly one i64. Any other signature
    /// surfaces as `AfterburnerError::Engine`.
    ///
    /// `fuel` - optional instruction budget. `None` uses the crate-internal
    /// default (100 million instructions). Pass `Some(u64::MAX)` for an effectively unlimited
    /// budget (production callers should supply an explicit bound so runaway
    /// modules surface as `FuelExhausted` rather than hanging the thread).
    pub fn run(
        &self,
        module: &EmbedderModule,
        export: &str,
        fuel: Option<u64>,
    ) -> Result<EmbedderRunOutput> {
        // Build the store state. For WASI modules, create the pipe once and
        // share it: one clone goes to the WASI context (receives the writes),
        // the other is kept in `WasiStateInner::stdout` for reading after the run.
        let state = if module.wasi {
            let pipe = MemoryOutputPipe::new(1024 * 1024);
            let ctx = WasiCtxBuilder::new().stdout(pipe.clone()).build_p1();
            EmbedderState {
                wasi: Some(WasiStateInner { ctx, stdout: pipe }),
                pyodide_memory: None,
                pyodide_table: None,
                pyodide_stack_pointer: None,
                pyodide_side_stack_pointer: None,
                pyodide_cpp_exception_tag: None,
                pyodide_c_longjmp_tag: None,
                wasi_stdout: Vec::new(),
                fs: InMemFs::new(),
                rw_preopens: Vec::new(),
                fs_preopens: Vec::new(),
                last_invoke_idx: u64::MAX,
                cxa_thrown_ptr: 0,
                cxa_throw_count: 0,
                cxa_throw_log: Vec::new(),
                fs_path_log: std::collections::VecDeque::new(),
                side_modules: SideModuleRegistry::new(),
                main_instance: None,
                ffi_free_slots: Vec::new(),
                #[cfg(feature = "daemon")]
                daemon_net: None,
                #[cfg(feature = "daemon")]
                manifold: None,
                #[cfg(feature = "daemon")]
                socket_state: None,
                #[cfg(feature = "daemon")]
                daemon_workers: None,
                #[cfg(feature = "daemon")]
                daemon_sab: None,
                #[cfg(feature = "daemon")]
                process_state: None,
                #[cfg(feature = "daemon")]
                daemon_dgram_py: None,
                #[cfg(all(feature = "daemon", unix))]
                daemon_unix: None,
                entropy: EntropySource::Deterministic,
                host_context: None,
                limits: TrackedLimits::default(),
            }
        } else {
            EmbedderState {
                wasi: None,
                pyodide_memory: None,
                pyodide_table: None,
                pyodide_stack_pointer: None,
                pyodide_side_stack_pointer: None,
                pyodide_cpp_exception_tag: None,
                pyodide_c_longjmp_tag: None,
                wasi_stdout: Vec::new(),
                fs: InMemFs::new(),
                rw_preopens: Vec::new(),
                fs_preopens: Vec::new(),
                last_invoke_idx: u64::MAX,
                cxa_thrown_ptr: 0,
                cxa_throw_count: 0,
                cxa_throw_log: Vec::new(),
                fs_path_log: std::collections::VecDeque::new(),
                side_modules: SideModuleRegistry::new(),
                main_instance: None,
                ffi_free_slots: Vec::new(),
                #[cfg(feature = "daemon")]
                daemon_net: None,
                #[cfg(feature = "daemon")]
                manifold: None,
                #[cfg(feature = "daemon")]
                socket_state: None,
                #[cfg(feature = "daemon")]
                daemon_workers: None,
                #[cfg(feature = "daemon")]
                daemon_sab: None,
                #[cfg(feature = "daemon")]
                process_state: None,
                #[cfg(feature = "daemon")]
                daemon_dgram_py: None,
                #[cfg(all(feature = "daemon", unix))]
                daemon_unix: None,
                entropy: EntropySource::Deterministic,
                host_context: None,
                limits: TrackedLimits::default(),
            }
        };

        let initial_fuel = fuel.unwrap_or(DEFAULT_FUEL);
        let mut store = Store::new(&module.engine, state);
        store
            .set_fuel(initial_fuel)
            .map_err(|e| AfterburnerError::Engine(format!("embedder set_fuel: {e}")))?;

        let instance = module
            .instance_pre
            .instantiate(&mut store)
            .map_err(|e| AfterburnerError::Engine(format!("embedder instantiate: {e}")))?;

        let func = instance
            .get_typed_func::<(), i64>(&mut store, export)
            .map_err(|e| {
                AfterburnerError::Engine(format!(
                    "embedder export `{export}`: {e} \
                     (must exist and have signature () -> i64)"
                ))
            })?;

        let result = func.call(&mut store, ()).map_err(|trap| {
            if let Some(t) = trap.downcast_ref::<Trap>() {
                return match t {
                    Trap::OutOfFuel => AfterburnerError::FuelExhausted,
                    Trap::Interrupt => AfterburnerError::Timeout,
                    other => AfterburnerError::WasmTrap(format!("embedder trap: {other}")),
                };
            }
            AfterburnerError::WasmTrap(format!("embedder trap: {trap}"))
        })?;

        // Read before `store.into_data()` below consumes the store; see
        // `run_command_impl`'s identical comment for why `unwrap_or(0)` is
        // the right fallback rather than a hard error.
        let fuel_consumed = initial_fuel.saturating_sub(store.get_fuel().unwrap_or(0));

        let stdout = match store.into_data().wasi {
            Some(w) => w.stdout.contents().to_vec(),
            None => Vec::new(),
        };

        // `run` wires no stderr pipe (the typed-export path is for pure compute,
        // not a command emitting diagnostics); stderr is captured by
        // `run_command` instead.
        Ok(EmbedderRunOutput {
            result,
            stdout,
            stderr: Vec::new(),
            fuel_consumed,
            memory_limit_hit: false,
        })
    }

    /// Run a WASI *command* module: one that exports `_start` with signature
    /// `() -> ()` and signals its exit code via `proc_exit`.
    ///
    /// Unlike [`run`][Self::run], `run_command`:
    ///
    /// * Calls `_start` (no typed result - the module exits via `proc_exit`).
    /// * Threads argv and preopened directories from `opts` into the WASI
    ///   context so the module can read its arguments and access its stdlib.
    /// * Returns `Ok(EmbedderRunOutput { result: exit_code, stdout, stderr,
    ///   fuel_consumed })` on a clean exit (exit code 0 is success; non-zero
    ///   is surfaced in `result` rather than as an error, matching POSIX
    ///   convention). Both fd 1 (`stdout`) and fd 2 (`stderr`) are captured.
    /// * Returns `Err(AfterburnerError::FuelExhausted)` if the module runs out
    ///   of fuel, and `Err(AfterburnerError::WasmTrap(_))` for any other trap.
    ///
    /// The module must be compiled with `wasi: true`; `run_command` asserts
    /// this and returns `AfterburnerError::Engine` if not.
    ///
    /// ## CPython example
    ///
    /// ```no_run
    /// use afterburner_wasi::embedder_vm::{EmbedderVm, WasiCommandOpts};
    ///
    /// let wasm = std::fs::read("/tmp/python.wasm").unwrap();
    /// let vm = EmbedderVm::new().unwrap();
    /// let module = vm.compile(&wasm, true, |_| Ok(())).unwrap();
    /// let opts = WasiCommandOpts::new()
    ///     .args(["python", "-c", "print(sum(range(100)))"]);
    /// let out = vm.run_command(&module, opts, None).unwrap();
    /// println!("{}", String::from_utf8_lossy(&out.stdout));
    /// ```
    pub fn run_command(
        &self,
        module: &EmbedderModule,
        opts: WasiCommandOpts,
        fuel: Option<u64>,
    ) -> Result<EmbedderRunOutput> {
        self.run_command_impl(module, opts, fuel, None)
    }

    /// Like [`run_command`][Self::run_command] but threads a recording /
    /// replaying host ([`HostContext`](afterburner_core::HostContext)) into the
    /// run. The effect-wrapped preview1 imports (see [`crate::effect_wasi`])
    /// read it from [`EmbedderState::host_context`] at call time:
    /// `on_host_call` returning `Some` replays a recorded value, `None` records
    /// the produced one. Pass `None` for a sealed run (identical to
    /// [`run_command`][Self::run_command]).
    ///
    /// This is the R4 seam: a session reuses one host and one preopen root
    /// across successive calls, so a later run observes what an earlier one
    /// recorded.
    pub fn run_command_with_host(
        &self,
        module: &EmbedderModule,
        opts: WasiCommandOpts,
        fuel: Option<u64>,
        host_context: Option<Arc<dyn afterburner_core::HostContext>>,
    ) -> Result<EmbedderRunOutput> {
        self.run_command_impl(module, opts, fuel, host_context)
    }

    /// Shared setup + `_start` call, factored out of [`run_command_impl`]
    /// and [`run_command_bounded`] so the two differ only in how they turn
    /// `call_result` into their own return shape - never in how the store,
    /// preopens, or capture pipes are built. Nothing here decides what a
    /// trap MEANS; it just runs the guest to completion (or a trap) and
    /// hands back everything captured along the way.
    fn run_command_raw(
        &self,
        module: &EmbedderModule,
        opts: WasiCommandOpts,
        fuel: Option<u64>,
        host_context: Option<Arc<dyn afterburner_core::HostContext>>,
        timeout: Option<Duration>,
    ) -> Result<RawCommandOutput> {
        if !module.wasi {
            return Err(AfterburnerError::Engine(
                "run_command requires a module compiled with wasi: true".into(),
            ));
        }

        let pipe = MemoryOutputPipe::new(4 * 1024 * 1024);
        // Capture stderr too. A command module (CRuby, a C program) writes its
        // diagnostics to fd 2; without this they are silently dropped and a
        // failing run looks like an empty success. The pipe is read after the
        // run via this retained handle (it is `Clone`; the clone goes to the
        // ctx, this copy stays here).
        let err_pipe = MemoryOutputPipe::new(4 * 1024 * 1024);

        let mut builder = WasiCtxBuilder::new();
        builder.stdout(pipe.clone()).stderr(err_pipe.clone());
        if let Some(bytes) = &opts.stdin {
            builder.stdin(MemoryInputPipe::new(bytes.clone()));
        }

        if !opts.args.is_empty() {
            builder.args(&opts.args);
        }

        for (key, val) in &opts.env_vars {
            builder.env(key, val);
        }

        // Capture-mode selection. A recording host with at least one preopen is
        // the **host-backed** capture (increment 2): the shadowed `fd_prestat_*`
        // owns the preopen fd table over the real host directories, so the stock
        // wasmtime-wasi preopens are NOT added to the ctx (they would collide on
        // fds 3, 4, 5 with the owned table). Every other run (sealed, or the WAT
        // conformance path which passes a host but no preopens) keeps the stock
        // preopen path verbatim, so it stays byte-identical to before.
        let host_backed =
            host_context.is_some() && !(opts.preopens_ro.is_empty() && opts.preopens_rw.is_empty());

        if !host_backed {
            for (host_path, guest_path) in &opts.preopens_ro {
                builder
                    .preopened_dir(host_path, guest_path, FsPerms::ReadOnly)
                    .map_err(|e| {
                        AfterburnerError::Engine(format!(
                            "embedder preopen-ro {}: {e}",
                            host_path.display()
                        ))
                    })?;
            }

            for (host_path, guest_path) in &opts.preopens_rw {
                builder
                    .preopened_dir(host_path, guest_path, FsPerms::ReadWrite)
                    .map_err(|e| {
                        AfterburnerError::Engine(format!(
                            "embedder preopen-rw {}: {e}",
                            host_path.display()
                        ))
                    })?;
            }
        }

        // Seed the owned fd table + preopen advertisement for the fs capture
        // variant. Three cases (see [`EmbedderState::fs_preopens`]):
        //   * no host              -> empty (stock wasmtime-wasi fs path; sealed).
        //   * host, no preopens    -> in-memory root `/` at fd 3 (increment 1).
        //   * host, with preopens  -> host-backed set, fds 3.. in advertised
        //                             order (read-only first, read-write last).
        let (fs, fs_preopens, rw_preopens) = if !host_backed {
            if host_context.is_some() {
                (
                    InMemFs::new_with_root_preopen(),
                    vec![Preopen {
                        fd: 3,
                        guest_path: "/".to_owned(),
                        host_path: None,
                        writable: true,
                    }],
                    Vec::new(),
                )
            } else {
                (InMemFs::new(), Vec::new(), Vec::new())
            }
        } else {
            let mut fs_preopens = Vec::new();
            let mut rw_preopens: Vec<(PathBuf, String)> = Vec::new();
            let mut guest_paths: Vec<String> = Vec::new();
            let mut fd = 3i32;
            for (host_path, guest_path) in &opts.preopens_ro {
                fs_preopens.push(Preopen {
                    fd,
                    guest_path: guest_path.clone(),
                    host_path: Some(host_path.clone()),
                    writable: false,
                });
                guest_paths.push(guest_path.clone());
                fd += 1;
            }
            for (host_path, guest_path) in &opts.preopens_rw {
                fs_preopens.push(Preopen {
                    fd,
                    guest_path: guest_path.clone(),
                    host_path: Some(host_path.clone()),
                    writable: true,
                });
                rw_preopens.push((host_path.clone(), guest_path.clone()));
                guest_paths.push(guest_path.clone());
                fd += 1;
            }
            (
                InMemFs::new_host_backed(&guest_paths),
                fs_preopens,
                rw_preopens,
            )
        };

        let now = std::time::Instant::now();
        let deadline = timeout.and_then(|d| now.checked_add(d));
        let ctx = builder.build_p1().deadline(deadline);
        let state = EmbedderState {
            wasi: Some(WasiStateInner { ctx, stdout: pipe }),
            pyodide_memory: None,
            pyodide_table: None,
            pyodide_stack_pointer: None,
            pyodide_side_stack_pointer: None,
            pyodide_cpp_exception_tag: None,
            pyodide_c_longjmp_tag: None,
            wasi_stdout: Vec::new(),
            // The fs-wired capture variant ([`crate::effect_wasi_fs`]) owns its
            // own fd table over this `InMemFs`; seeded above per capture mode. A
            // sealed run (no host) leaves it the empty default the stock
            // wasmtime-wasi fs path never touches, so the sealed path stays
            // byte-identical.
            fs,
            rw_preopens,
            fs_preopens,
            last_invoke_idx: u64::MAX,
            cxa_thrown_ptr: 0,
            cxa_throw_count: 0,
            cxa_throw_log: Vec::new(),
            fs_path_log: std::collections::VecDeque::new(),
            side_modules: SideModuleRegistry::new(),
            main_instance: None,
            ffi_free_slots: Vec::new(),
            #[cfg(feature = "daemon")]
            daemon_net: None,
            #[cfg(feature = "daemon")]
            manifold: None,
            #[cfg(feature = "daemon")]
            socket_state: None,
            #[cfg(feature = "daemon")]
            daemon_workers: None,
            #[cfg(feature = "daemon")]
            daemon_sab: None,
            #[cfg(feature = "daemon")]
            process_state: None,
            #[cfg(feature = "daemon")]
            daemon_dgram_py: None,
            #[cfg(all(feature = "daemon", unix))]
            daemon_unix: None,
            entropy: EntropySource::Deterministic,
            // R4: the per-run recording/replaying host consulted by the
            // effect-wrapped preview1 shims (see `crate::effect_wasi`).
            host_context,
            limits: opts
                .max_memory_bytes
                .map(TrackedLimits::with_memory_size)
                .unwrap_or_default(),
        };

        let initial_fuel = fuel.unwrap_or(DEFAULT_FUEL);
        let mut store = Store::new(&module.engine, state);
        store
            .set_fuel(initial_fuel)
            .map_err(|e| AfterburnerError::Engine(format!("embedder set_fuel: {e}")))?;
        if opts.max_memory_bytes.is_some() {
            store.limiter(|state: &mut EmbedderState| &mut state.limits);
        }
        // Always set a deadline, even when `timeout` is `None`: a store's
        // default deadline is 0 (already "elapsed"), so on an engine that
        // does have epoch interruption enabled (`shared_epoch_vm`'s), an
        // unset deadline would trap on the very first check. Harmless on
        // `module.engine`s without epoch interruption - `Store::
        // set_epoch_deadline`'s own doc: the value is only ever consulted
        // when the compiled guest carries epoch-check instrumentation,
        // which only `deterministic_engine_with_epoch` turns on. `ticks / 2`
        // of `u64::MAX` at `EPOCH_TICK_PERIOD_MS` per tick outlives any run.
        let ticks = match timeout {
            Some(d) => crate::chamber::deadline_ticks(self.epoch_clock(), d, now),
            None => u64::MAX / 2,
        };
        store.set_epoch_deadline(ticks);

        let instance = module
            .instance_pre
            .instantiate(&mut store)
            .map_err(|e| AfterburnerError::Engine(format!("embedder instantiate: {e}")))?;

        let start_fn = instance.get_func(&mut store, "_start").ok_or_else(|| {
            AfterburnerError::Engine(
                "module does not export `_start` (not a WASI command module)".into(),
            )
        })?;

        // Call _start with no params and no expected results.
        // proc_exit() causes an anyhow error wrapping I32Exit; any other trap
        // surfaces as WasmTrap. We extract the stdout before returning in all
        // paths so captures are never lost.
        let call_result = start_fn.call(&mut store, &[], &mut []);

        // Read before `store.into_data()` below consumes the store: fuel
        // consumption is always enabled on `deterministic_engine`'s config
        // (the whole budget-enforcement premise depends on it), so
        // `get_fuel` erroring here would mean that invariant broke, not a
        // real "unmeasured" case -- `unwrap_or` a decode-neutral `0` rather
        // than fail an otherwise-successful run over the metric.
        let fuel_consumed = initial_fuel.saturating_sub(store.get_fuel().unwrap_or(0));

        // Stdout capture is a single namespace. The fs-wired capture variant
        // routes fd 1/2 writes into `wasi_stdout`; the stock variant routes them
        // into the wasmtime-wasi pipe. Prefer `wasi_stdout` when it holds bytes
        // (the recording path), else read the pipe - one path, no second branch.
        let data = store.into_data();
        let memory_limit_hit = data.limits.memory_limit_hit;
        let pipe_stdout = data
            .wasi
            .map(|w| w.stdout.contents().to_vec())
            .unwrap_or_default();
        let stdout = if data.wasi_stdout.is_empty() {
            pipe_stdout
        } else {
            data.wasi_stdout
        };

        Ok(RawCommandOutput {
            call_result,
            stdout,
            stderr: err_pipe.contents().to_vec(),
            fuel_consumed,
            memory_limit_hit,
        })
    }

    /// Shared body of [`run_command`][Self::run_command] and
    /// [`run_command_with_host`][Self::run_command_with_host]: turns the raw
    /// `_start` outcome into today's `Result<EmbedderRunOutput>` contract -
    /// `Ok` on a clean exit or `proc_exit(N)`, `Err` on any bound (fuel,
    /// timeout) or trap. Unchanged in observable behaviour from before
    /// [`run_command_raw`] was factored out.
    fn run_command_impl(
        &self,
        module: &EmbedderModule,
        opts: WasiCommandOpts,
        fuel: Option<u64>,
        host_context: Option<Arc<dyn afterburner_core::HostContext>>,
    ) -> Result<EmbedderRunOutput> {
        let raw = self.run_command_raw(module, opts, fuel, host_context, None)?;
        let exit_code = match raw.call_result {
            Ok(_) => 0i64,
            Err(ref e) => {
                // proc_exit(N) produces I32Exit(N). Depending on the wasmtime
                // version, I32Exit may be the outermost error (direct downcast)
                // or buried inside an anyhow context chain; check both.
                let i32_exit = e
                    .downcast_ref::<I32Exit>()
                    .or_else(|| e.chain().find_map(|cause| cause.downcast_ref::<I32Exit>()));
                if let Some(exit) = i32_exit {
                    exit.0 as i64
                } else if let Some(t) = e
                    .downcast_ref::<Trap>()
                    .or_else(|| e.chain().find_map(|cause| cause.downcast_ref::<Trap>()))
                {
                    return match t {
                        Trap::OutOfFuel => Err(AfterburnerError::FuelExhausted),
                        Trap::Interrupt => Err(AfterburnerError::Timeout),
                        other => Err(AfterburnerError::WasmTrap(format!(
                            "embedder command trap: {other}"
                        ))),
                    };
                } else {
                    return Err(AfterburnerError::WasmTrap(format!(
                        "embedder command trap: {e}"
                    )));
                }
            }
        };

        Ok(EmbedderRunOutput {
            result: exit_code,
            stdout: raw.stdout,
            stderr: raw.stderr,
            fuel_consumed: raw.fuel_consumed,
            memory_limit_hit: raw.memory_limit_hit,
        })
    }

    /// Like [`run_command`][Self::run_command] /
    /// [`run_command_with_host`][Self::run_command_with_host], but never
    /// discards a captured partial run on a bound: fuel exhaustion, a
    /// wall-clock interrupt, or any other trap all come back as
    /// `Ok(BoundedCommandOutput)` carrying whatever
    /// stdout/stderr/fuel the guest produced before the bound fired, with the
    /// classification in `outcome` instead of the `Result` error channel.
    /// `Err` is reserved for a failure that happens before the guest ever
    /// runs (a bad preopen path, a module that is not a WASI command) -
    /// exactly the same failures [`run_command`][Self::run_command] surfaces
    /// as `Err` today.
    ///
    /// This is the seam a caller-facing "run one guest to completion,
    /// bounded, with everything captured" API needs: a bound firing must not
    /// be indistinguishable from a setup failure, and partial output must
    /// survive it.
    ///
    /// `timeout`, when `Some`, is only a real wall-clock bound if `self`
    /// wraps an engine built with epoch interruption enabled - i.e. `self`
    /// is [`shared_epoch_vm`], not a plain [`EmbedderVm::new`]. On a plain
    /// engine the deadline is still set (harmless) but never checked, since
    /// the compiled guest carries no epoch-check instrumentation to check
    /// it against, so the run is unbounded in wall-clock time regardless of
    /// what `timeout` says. Granularity is one [`EPOCH_TICK_PERIOD_MS`]
    /// tick: a shorter request rounds up to it. The run is stopped no earlier
    /// than one tick before `timeout` and no later than one late ticker wake
    /// after it.
    pub fn run_command_bounded(
        &self,
        module: &EmbedderModule,
        opts: WasiCommandOpts,
        fuel: Option<u64>,
        host_context: Option<Arc<dyn afterburner_core::HostContext>>,
        timeout: Option<Duration>,
    ) -> Result<BoundedCommandOutput> {
        let raw = self.run_command_raw(module, opts, fuel, host_context, timeout)?;
        let outcome = match raw.call_result {
            Ok(_) => CommandOutcome::Exited(0),
            Err(ref e) => {
                let i32_exit = e
                    .downcast_ref::<I32Exit>()
                    .or_else(|| e.chain().find_map(|cause| cause.downcast_ref::<I32Exit>()));
                if let Some(exit) = i32_exit {
                    CommandOutcome::Exited(exit.0)
                } else if let Some(t) = e
                    .downcast_ref::<Trap>()
                    .or_else(|| e.chain().find_map(|cause| cause.downcast_ref::<Trap>()))
                {
                    match t {
                        Trap::OutOfFuel => CommandOutcome::OutOfFuel,
                        Trap::Interrupt => CommandOutcome::Timeout,
                        other => CommandOutcome::Trapped(format!("embedder command trap: {other}")),
                    }
                } else {
                    CommandOutcome::Trapped(format!("embedder command trap: {e}"))
                }
            }
        };

        Ok(BoundedCommandOutput {
            outcome,
            stdout: raw.stdout,
            stderr: raw.stderr,
            fuel_consumed: raw.fuel_consumed,
            memory_limit_hit: raw.memory_limit_hit,
        })
    }
}

#[cfg(test)]
mod tests;
