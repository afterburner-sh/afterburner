// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 vertexclique
// Licensed under the Business Source License 1.1.
// Change Date: 10 years after this version's release. Change License: Apache-2.0.

//! `DaemonShardPool` - N independent `DaemonRuntime` instances, each
//! served from a dedicated OS thread. The shared `DaemonHttp`
//! coordinator binds one TCP listener per port; the pool's
//! dispatcher task drains the central event channel and round-robins
//! each request to a shard's mailbox. Per-shard event sources
//! (timers, worker_threads, net, tls, dgram) are polled by each
//! shard's own loop on its own daemon - events can't smuggle across
//! shard boundaries.
//!
//! Sandbox boundary preserved per-shard: every shard owns its own
//! `Manifold` clone (`Manifold` is a pure value type with no shared
//! mutex, so the clone is behaviourally equal). Capability gates
//! (`fs`, `net`, `env`, `crypto`, `child_process`) apply per-Store
//! identically. Wasmtime guarantees per-Store memory isolation, so
//! a buggy or hostile script in one shard cannot read another
//! shard's heap.
//!
//! Resource budget surfaced at pool spawn: with `N` shards and a
//! `BURN_MAX_LINEAR_MEMORY` per-Store cap of `M`, the worst-case
//! linear-memory usage is `N × M`. Same multiplier applies to the
//! `worker_threads` budget (`N × WorkerConfig::max_concurrent`).
//! Operators size the container (CPU + memory) at the deployment
//! layer - `available_parallelism()` honours cgroup CPU quotas, so
//! `docker run --cpus=4` produces 4 shards automatically.
//!
//! Shard panic isolation: every dispatch call is wrapped in
//! `catch_unwind`. A panicking shard's reply is dropped (HTTP 500
//! at the HTTP layer); the pool keeps serving from surviving
//! shards. The pool's `shards_alive()` reports liveness for tests
//! and ops.
//!
//! Lock-free arbitration: shards' `app.listen(port)` calls converge
//! on a single bound socket via `kovan_map::HopscotchMap::
//! get_or_insert` (CAS-based, no Mutex). Per-request dispatch uses
//! an `AtomicUsize` round-robin counter; the per-shard mailbox is a
//! bounded `nuclei::sync::mpsc` channel.

#![cfg(feature = "daemon")]

use crate::daemon_dgram::DaemonDgram;
#[cfg(unix)]
use crate::daemon_envelopes::unix_event_to_envelope;
use crate::daemon_envelopes::{
    dgram_event_to_envelope, http_event_to_envelope, net_event_to_envelope, tls_event_to_envelope,
    worker_event_to_envelope,
};
use crate::daemon_http::{DaemonEvent, DaemonHttp};
use crate::daemon_net::DaemonNet;
use crate::daemon_port_claims::SharedPortClaims;
use crate::daemon_runtime::DaemonRuntime;
use crate::daemon_tls::DaemonTls;
#[cfg(unix)]
use crate::daemon_unix::DaemonUnix;
use crate::daemon_workers::{DaemonWorkers, WorkerConfig};
use crate::host::TranspileFn;
use afterburner_core::threads::{self, ThreadKind};
use afterburner_core::{
    AfterburnerError, HostContext, Manifold, Result, ScriptInvocation, SharedStateStore,
};
use nuclei::sync::mpsc;
use std::io::Write;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use wasmtime::{Engine, InstancePre};

/// Default per-shard mailbox depth. Bounded so a stalled shard
/// can't accumulate unbounded HTTP request memory; deep enough to
/// absorb a ~300 ms burst on the user's box.
pub const DEFAULT_SHARD_QUEUE_DEPTH: usize = 256;

/// Hard ceiling on shard count. Pinned to match Wasmtime's
/// `POOL_TOTAL_MEMORIES = 128` (set in `wasm_engine.rs`) - the
/// pooling allocator pre-allocates that many instance slots, and
/// each shard claims one. Exceeding the pool would fail
/// `instance_pre.instantiate()` on shards 128+ with
/// "no available memory slot" errors. `available_parallelism()`
/// rarely returns more than 128 even on Threadripper-class
/// hardware; the cap also keeps a misconfiguration from spawning
/// thousands of OS threads.
pub const MAX_SHARDS: usize = 128;

/// Configuration for spawning a `DaemonShardPool`.
pub struct ShardPoolConfig {
    /// Maximum number of shards to spawn. The pool may spawn FEWER
    /// than this if shard 0's init does not bind an HTTP listener
    /// (see `expand_only_for_http_listener`). `1` reduces to the
    /// legacy single-runtime semantics; `≥2` enables cluster-
    /// mode-style per-shard JS state for HTTP daemons.
    pub shard_count: usize,
    /// When `true` (the default), the pool only multi-shards when
    /// shard 0's daemon-init bound at least one HTTP listener.
    /// Non-HTTP daemons (timer-only scripts, raw `net`/`tls`/
    /// `dgram` servers, scripts that just open outbound clients)
    /// stay single-shard so init-time side effects (`net.connect`,
    /// `setInterval`, `fetch`, etc.) don't multiply by N.
    ///
    /// Set to `false` for the legacy "always multi-shard" behavior,
    /// useful for benchmarks where init is intentionally trivial
    /// and the amplification doesn't matter.
    pub expand_only_for_http_listener: bool,
    pub engine: Engine,
    pub instance_pre: Arc<InstancePre<crate::host::HostState>>,
    /// Pre-compiled daemon-init bytecode (B4). Shared via `Arc`
    /// so all `N` shards skip the per-launch source compile and
    /// run init from the same bytecode buffer.
    pub init_bytecode: Arc<Vec<u8>>,
    pub manifold: Manifold,
    pub state_store: Option<SharedStateStore>,
    pub host_context: Option<Arc<dyn HostContext>>,
    /// Shared HTTP coordinator. The pool flips `enable_shared_listeners()`
    /// on this so per-shard `app.listen(port)` calls converge on a
    /// single bound socket. Callers must not flip this themselves
    /// before passing it in.
    pub daemon_http: Arc<DaemonHttp>,
    pub transpile_hook: Option<TranspileFn>,
    pub worker_config: WorkerConfig,
    /// The nuclei runtime every coordinator of every shard spawns its IO tasks on.
    pub runtime: nuclei::runtime::RuntimeHandle,
    pub invocation: ScriptInvocation,
    pub shutdown: Arc<AtomicBool>,
    /// Override for the per-shard mailbox depth. `None` -> default.
    pub queue_depth_per_shard: Option<usize>,
    /// Optional AF_UNIX coordinator. `None` when not on unix or when
    /// the script doesn't use Unix-domain sockets.
    #[cfg(unix)]
    pub unix_coord: Option<Arc<DaemonUnix>>,
}

/// Pool of N daemon runtime shards.
pub struct DaemonShardPool {
    shards: Vec<ShardHandle>,
    daemon_http: Arc<DaemonHttp>,
    /// The dispatcher task that drains `daemon_http`'s event channel
    /// and routes each event to a shard. Lives for the pool's
    /// lifetime; abort on `Drop`.
    dispatcher_task: Option<nuclei::task::Task<()>>,
    /// Per-shard init outcomes - collected during spawn().
    init_results: Vec<InitResult>,
}

struct ShardHandle {
    /// Mailbox for HTTP events dispatched from the dispatcher to
    /// this shard.
    http_tx: mpsc::Sender<DaemonEvent>,
    /// Thread join handle; `None` after the pool's `Drop` joins.
    join: Option<JoinHandle<()>>,
    /// Per-shard alive flag; cleared when the shard thread exits
    /// (cleanly or via panic).
    alive: Arc<AtomicBool>,
    /// Per-shard `has_refs` mirror; cleared by the shard's loop on
    /// natural exit (no listeners + no ref'd timers + no alive
    /// workers).
    has_refs: Arc<AtomicBool>,
    /// Per-shard request counter; incremented before each HTTP
    /// dispatch, decremented after. Tests use this to verify
    /// round-robin distribution.
    requests_handled: Arc<AtomicUsize>,
}

/// Per-shard daemon-init outcome. Stdout/stderr captured so the
/// caller can flush them in deterministic shard order rather than
/// interleaved across N threads.
#[derive(Debug)]
pub struct InitResult {
    pub shard_idx: usize,
    pub has_refs: bool,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

enum InitOutcome {
    Ok(InitResult),
    Err {
        shard_idx: usize,
        /// The original error preserved as-is so the CLI can
        /// match on `AfterburnerError::ProcessExit(code)` and
        /// propagate the right exit code (instead of collapsing
        /// every init error to `exit(1)`).
        error: AfterburnerError,
        stdout: Vec<u8>,
        stderr: Vec<u8>,
    },
}

impl DaemonShardPool {
    /// Spawn the pool. Each shard runs its daemon-init synchronously
    /// (via `run_init_with_bytecode`) and reports outcome before
    /// `spawn` returns. If any shard's init fails, all shards are
    /// torn down and the failure is surfaced.
    pub fn spawn(cfg: ShardPoolConfig) -> Result<Self> {
        if cfg.shard_count < 1 {
            return Err(AfterburnerError::Engine("shard_count must be ≥ 1".into()));
        }
        if cfg.shard_count > MAX_SHARDS {
            return Err(AfterburnerError::Engine(format!(
                "shard_count must be ≤ {MAX_SHARDS} (got {})",
                cfg.shard_count
            )));
        }

        // Flip the shared-listener arbitration on. Multi-shard or
        // not, we're going through the pool, and the contract is
        // that shards' `app.listen(port)` calls converge on a single
        // bound socket. Single-shard mode (N=1) still gets correct
        // behavior because there's no second shard to race with.
        cfg.daemon_http.enable_shared_listeners();

        // Build a shared port-claim arbiter for the non-HTTP
        // coordinators (DaemonNet / DaemonTls / DaemonDgram). HTTP
        // uses its own embedded arbiter inside DaemonHttp; the rest
        // share this one. See `daemon_port_claims` for the contract.
        let shared_claims = SharedPortClaims::new();

        let queue_depth = cfg
            .queue_depth_per_shard
            .unwrap_or(DEFAULT_SHARD_QUEUE_DEPTH);
        let (init_tx, init_rx) = std::sync::mpsc::channel::<InitOutcome>();
        // The embedder's budget caps the configured count so shards never oversubscribe its cores.
        let shard_count = cfg.shard_count.min(threads::budget().daemon_shards.max(1));
        let mut shards = Vec::with_capacity(shard_count);
        let mut init_results: Vec<InitResult> = Vec::with_capacity(shard_count);
        let mut first_failure: Option<(usize, AfterburnerError, Vec<u8>, Vec<u8>)> = None;

        // Helper to spawn a single shard. Used twice: once eagerly
        // for shard 0 (so we can probe the post-init state before
        // committing to N), and again for shards 1..N-1 if we
        // decide to expand.
        let spawn_one = |shard_idx: usize, shards: &mut Vec<ShardHandle>| -> Result<()> {
            let (http_tx, http_rx) = mpsc::channel::<DaemonEvent>(queue_depth);
            let alive = Arc::new(AtomicBool::new(true));
            let has_refs = Arc::new(AtomicBool::new(false));
            let requests_handled = Arc::new(AtomicUsize::new(0));

            let args = ShardThreadArgs {
                shard_idx,
                engine: cfg.engine.clone(),
                instance_pre: cfg.instance_pre.clone(),
                bytecode: Arc::clone(&cfg.init_bytecode),
                manifold: cfg.manifold.clone(),
                state_store: cfg.state_store.clone(),
                host_context: cfg.host_context.clone(),
                daemon_http: Arc::clone(&cfg.daemon_http),
                shared_claims: Arc::clone(&shared_claims),
                transpile_hook: cfg.transpile_hook.clone(),
                worker_config: cfg.worker_config.clone(),
                runtime: cfg.runtime.clone(),
                http_rx,
                shutdown: Arc::clone(&cfg.shutdown),
                init_tx: init_tx.clone(),
                alive: Arc::clone(&alive),
                has_refs: Arc::clone(&has_refs),
                requests_handled: Arc::clone(&requests_handled),
                #[cfg(unix)]
                unix_coord: cfg.unix_coord.clone(),
            };

            let join = threads::spawn(
                ThreadKind::DaemonShard,
                shard_idx,
                format!("burn-shard-{shard_idx}"),
                move || {
                    shard_main(args);
                },
            )
            .map_err(|e| AfterburnerError::Engine(format!("spawn shard {shard_idx}: {e}")))?;

            shards.push(ShardHandle {
                http_tx,
                join: Some(join),
                alive,
                has_refs,
                requests_handled,
            });
            Ok(())
        };

        // Phase 1: spawn shard 0 only, wait for its init outcome.
        // This lets us inspect post-init state (specifically: did
        // user code bind an HTTP listener?) BEFORE committing to N
        // shards. The motivation is correctness, not perf: if init
        // does `net.connect(api)` or `setInterval(refresh, 1000)`
        // at the top level, we don't want to multiply those side
        // effects N times. HTTP daemons are the multi-shard sweet
        // spot - the bound listener is the dispatch boundary, and
        // every shard needs its own JS state to handle requests in
        // parallel. Non-HTTP daemons stay single-shard.
        spawn_one(0, &mut shards)?;
        let shard0_outcome = init_rx
            .recv()
            .map_err(|_| AfterburnerError::Engine("shard 0 dropped before init".into()))?;
        match shard0_outcome {
            InitOutcome::Ok(r) => init_results.push(r),
            InitOutcome::Err {
                shard_idx,
                error,
                stdout,
                stderr,
            } => {
                first_failure = Some((shard_idx, error, stdout, stderr));
            }
        }

        // Phase 2: decide whether to expand. Only multi-shard if
        // shard 0 succeeded AND its init bound an HTTP listener
        // AND the caller actually wanted > 1 shard AND the
        // expansion gate is enabled (set false to force the
        // legacy "always multi-shard" behavior).
        let should_expand = first_failure.is_none()
            && shard_count > 1
            && (!cfg.expand_only_for_http_listener || cfg.daemon_http.listener_count() > 0);

        if should_expand {
            for shard_idx in 1..shard_count {
                if let Err(e) = spawn_one(shard_idx, &mut shards) {
                    first_failure = Some((shard_idx, e, Vec::new(), Vec::new()));
                    break;
                }
            }
        }

        // Drop the original sender so init_rx terminates after the
        // remaining shards (if any) report.
        drop(init_tx);

        // Phase 3: drain remaining init outcomes. If we expanded,
        // there are shard_count - 1 more to receive. If we didn't,
        // init_tx has already been fully released (only shard 0's
        // clone existed and fired) and recv loop terminates
        // immediately.
        while let Ok(outcome) = init_rx.recv() {
            match outcome {
                InitOutcome::Ok(r) => init_results.push(r),
                InitOutcome::Err {
                    shard_idx,
                    error,
                    stdout,
                    stderr,
                } => {
                    if first_failure.is_none() {
                        first_failure = Some((shard_idx, error, stdout, stderr));
                    } else {
                        // Subsequent failures are usually the same
                        // cause (every shard runs the same init); log
                        // briefly without verbatim repeat.
                        eprintln!("burn: shard {shard_idx} init also failed");
                    }
                }
            }
        }

        if let Some((shard_idx, error, stdout, stderr)) = first_failure {
            // Init failure: signal shutdown so all shards exit, drop
            // pool, propagate error. ProcessExit passes through
            // unchanged so the CLI can `std::process::exit(code)`
            // with the user's intended code instead of collapsing
            // to 1.
            cfg.shutdown.store(true, Ordering::Release);
            // Surface init's stdout/stderr to the user - useful for
            // diagnosing init failures (TS compile errors, missing
            // modules, etc.). For ProcessExit suppress the stderr
            // because there's nothing wrong - the user's script
            // intentionally exited.
            let _ = std::io::stdout().write_all(&stdout);
            if !matches!(error, AfterburnerError::ProcessExit(_)) {
                let _ = std::io::stderr().write_all(&stderr);
            }
            // Drop senders so any surviving shards' loops exit.
            drop(shards);
            return Err(match error {
                AfterburnerError::ProcessExit(code) => AfterburnerError::ProcessExit(code),
                other => AfterburnerError::Engine(format!("shard {shard_idx} init: {other}")),
            });
        }

        // Sort results by shard idx so callers see deterministic order.
        init_results.sort_by_key(|r| r.shard_idx);

        // Spawn the dispatcher task on the nuclei runtime. It drains
        // `daemon_http.event_rx` and RR-sends each event to a shard.
        let shard_senders: Vec<mpsc::Sender<DaemonEvent>> =
            shards.iter().map(|s| s.http_tx.clone()).collect();
        let shard_alives: Vec<Arc<AtomicBool>> =
            shards.iter().map(|s| Arc::clone(&s.alive)).collect();
        let shard_request_counters: Vec<Arc<AtomicUsize>> = shards
            .iter()
            .map(|s| Arc::clone(&s.requests_handled))
            .collect();
        let coord = Arc::clone(&cfg.daemon_http);
        let shutdown_disp = Arc::clone(&cfg.shutdown);

        let dispatcher_task = cfg.runtime.spawn(async move {
            run_dispatcher(
                coord,
                shard_senders,
                shard_alives,
                shard_request_counters,
                shutdown_disp,
            )
            .await;
        });

        Ok(Self {
            shards,
            daemon_http: cfg.daemon_http,
            dispatcher_task: Some(dispatcher_task),
            init_results,
        })
    }

    pub fn shard_count(&self) -> usize {
        self.shards.len()
    }

    /// Number of shard threads still running. A panicking shard sets
    /// its `alive` to false; tests use this to verify isolation.
    pub fn shards_alive(&self) -> usize {
        self.shards
            .iter()
            .filter(|s| s.alive.load(Ordering::Acquire))
            .count()
    }

    /// `true` if any shard reports refs (listener bound, ref'd timer,
    /// alive worker_threads child). The CLI uses this to decide
    /// whether to wait on the event loop or exit cleanly after init.
    pub fn any_has_refs(&self) -> bool {
        self.shards
            .iter()
            .any(|s| s.has_refs.load(Ordering::Acquire))
    }

    /// Per-shard init outcomes. Sorted by shard index.
    pub fn init_results(&self) -> &[InitResult] {
        &self.init_results
    }

    /// Per-shard request counters (`requests_handled[i]`). Tests use
    /// this to verify round-robin fairness.
    pub fn request_counts(&self) -> Vec<usize> {
        self.shards
            .iter()
            .map(|s| s.requests_handled.load(Ordering::Acquire))
            .collect()
    }

    pub fn daemon_http(&self) -> &Arc<DaemonHttp> {
        &self.daemon_http
    }

    /// Block until all shards exit naturally. Used by the CLI's
    /// shutdown path to drain in-flight requests. Does NOT signal
    /// shutdown - the caller must set the shutdown flag (or close
    /// listeners and clear timers) separately.
    pub fn join_all(&mut self) {
        for shard in &mut self.shards {
            if let Some(join) = shard.join.take() {
                let _ = join.join();
            }
        }
    }
}

impl Drop for DaemonShardPool {
    fn drop(&mut self) {
        // Join every shard as it drains: a shard ends when its event loop
        // empties (after its `beforeExit` and `exit` lifecycle, which may
        // re-arm it) or when the shutdown flag is raised. A shard holding a
        // listener never empties, so whoever drops a serving pool raises the
        // flag first, as the CLI's daemon mode does.
        for shard in &mut self.shards {
            if let Some(join) = shard.join.take() {
                let _ = join.join();
            }
        }
        // Dropping a nuclei task cancels it, which stops the dispatcher.
        drop(self.dispatcher_task.take());
    }
}

// ----- per-shard thread -----

struct ShardThreadArgs {
    shard_idx: usize,
    engine: Engine,
    instance_pre: Arc<InstancePre<crate::host::HostState>>,
    bytecode: Arc<Vec<u8>>,
    manifold: Manifold,
    state_store: Option<SharedStateStore>,
    host_context: Option<Arc<dyn HostContext>>,
    daemon_http: Arc<DaemonHttp>,
    /// Process-shared port arbiter for raw TCP / TLS / UDP
    /// listeners. Same `Arc` is handed to every shard so
    /// `net.createServer().listen(p)` (or the TLS / dgram
    /// equivalent) converges on a single owner without
    /// EADDRINUSE on followers.
    shared_claims: Arc<SharedPortClaims>,
    transpile_hook: Option<TranspileFn>,
    worker_config: WorkerConfig,
    runtime: nuclei::runtime::RuntimeHandle,
    http_rx: mpsc::Receiver<DaemonEvent>,
    shutdown: Arc<AtomicBool>,
    init_tx: std::sync::mpsc::Sender<InitOutcome>,
    alive: Arc<AtomicBool>,
    has_refs: Arc<AtomicBool>,
    requests_handled: Arc<AtomicUsize>,
    /// Optional AF_UNIX coordinator, shared across all shards.
    #[cfg(unix)]
    unix_coord: Option<Arc<DaemonUnix>>,
}

fn shard_main(args: ShardThreadArgs) {
    let shard_idx = args.shard_idx;
    let alive = Arc::clone(&args.alive);
    // Wrap the entire shard body in catch_unwind so a panic inside
    // user code (or our event loop) doesn't poison the pool.
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        shard_main_inner(args);
    }));
    if let Err(panic) = result {
        eprintln!("burn: shard {shard_idx} thread panicked: {panic:?}");
    }
    alive.store(false, Ordering::Release);
}

fn shard_main_inner(args: ShardThreadArgs) {
    let ShardThreadArgs {
        shard_idx,
        engine,
        instance_pre,
        bytecode,
        manifold,
        state_store,
        host_context,
        daemon_http,
        shared_claims,
        transpile_hook,
        worker_config,
        runtime,
        mut http_rx,
        shutdown,
        init_tx,
        alive: _alive,
        has_refs,
        requests_handled,
        #[cfg(unix)]
        unix_coord,
    } = args;

    // Step 1: instantiate the daemon Store on this thread.
    let mut daemon = match DaemonRuntime::instantiate(
        &engine,
        &instance_pre,
        manifold.clone(),
        state_store,
        host_context,
        Arc::clone(&daemon_http),
        transpile_hook,
    ) {
        Ok(d) => d,
        Err(e) => {
            let _ = init_tx.send(InitOutcome::Err {
                shard_idx,
                error: e,
                stdout: Vec::new(),
                stderr: Vec::new(),
            });
            return;
        }
    };

    // Step 2: install per-shard coordinators. Each gets the
    // shard's own Manifold clone (capability gates apply per-Store)
    // AND a reference to the same `shared_claims` arbiter so
    // `net.createServer().listen(p)` etc. converge on a single
    // owner across shards instead of fighting for the kernel-level
    // bind. See `daemon_port_claims` for the owner / follower
    // contract.
    let workers = DaemonWorkers::new_parent(manifold.clone(), worker_config);
    daemon.install_workers(Arc::clone(&workers));
    let net = DaemonNet::new_with_claims(
        runtime.clone(),
        manifold.clone(),
        Arc::clone(&shared_claims),
    );
    daemon.install_net(Arc::clone(&net));
    let tls = DaemonTls::new_with_claims(
        runtime.clone(),
        manifold.clone(),
        Arc::clone(&shared_claims),
    );
    daemon.install_tls(Arc::clone(&tls));
    let dgram = DaemonDgram::new_with_claims(runtime.clone(), manifold, shared_claims);
    daemon.install_dgram(Arc::clone(&dgram));
    #[cfg(unix)]
    if let Some(ref u) = unix_coord {
        daemon.install_unix(Arc::clone(u));
    }

    // Outbound HTTP coordinator - async per-shard. JS calls to
    // `http.request` / `https.request` / `fetch` go through this
    // coord, which spawns the actual round-trip on the same nuclei
    // runtime that drives http / net / tls. Responses come back
    // through a per-shard channel that the dispatch loop polls each
    // tick (added below alongside the other event sources).
    let http_outbound = crate::daemon_http_outbound::DaemonHttpOutbound::new(runtime.clone());
    daemon.install_http_outbound(Arc::clone(&http_outbound));

    // Inspector / Chrome DevTools Protocol coordinator. Cheap to
    // construct (no listener until `inspector.open(port)`); installed
    // unconditionally so the JS side's `__host_inspector_open` host
    // import lights up the moment user code enables the inspector.
    let inspector = crate::daemon_inspector::DaemonInspector::new(runtime.clone());
    daemon.install_inspector(Arc::clone(&inspector));

    // Step 3: run init from precompiled bytecode. The shared
    // `daemon_http` is in shared-listeners mode so this shard's
    // `app.listen(port)` either binds the real socket (first shard)
    // or rejoins the existing id (later shards), fully lock-free.
    if let Err(e) = daemon.run_init_with_bytecode(&bytecode) {
        let stdout = daemon.drain_stdout();
        let stderr = daemon.drain_stderr();
        let _ = init_tx.send(InitOutcome::Err {
            shard_idx,
            error: e,
            stdout,
            stderr,
        });
        return;
    }

    // Step 4: report init success + initial state.
    let stdout = daemon.drain_stdout();
    let stderr = daemon.drain_stderr();
    // Per-shard stdout/stderr high-water marks initialised to the
    // post-init lengths so the event-loop flush doesn't re-emit
    // init output. Only shard 0's init output is surfaced to the
    // user (via init_results); other shards' identical init output
    // is suppressed at flush time.
    let mut stdout_hw: usize = stdout.len();
    let mut stderr_hw: usize = stderr.len();
    let initial_has_refs = daemon.has_refs();
    has_refs.store(initial_has_refs, Ordering::Release);
    let _ = init_tx.send(InitOutcome::Ok(InitResult {
        shard_idx,
        has_refs: initial_has_refs,
        stdout,
        stderr,
    }));
    drop(init_tx); // close this end so the pool's recv loop terminates
    // after all N shards report

    // Step 5: enter the per-shard event loop.
    shard_event_loop(
        shard_idx,
        &mut daemon,
        &mut http_rx,
        &shutdown,
        &has_refs,
        &requests_handled,
        &mut stdout_hw,
        &mut stderr_hw,
    );
}

#[allow(clippy::too_many_arguments)]
fn shard_event_loop(
    shard_idx: usize,
    daemon: &mut DaemonRuntime,
    http_rx: &mut mpsc::Receiver<DaemonEvent>,
    shutdown: &Arc<AtomicBool>,
    has_refs: &Arc<AtomicBool>,
    requests_handled: &Arc<AtomicUsize>,
    stdout_hw: &mut usize,
    stderr_hw: &mut usize,
) {
    // Adaptive idle backoff: poll fast right after activity (an event is often
    // followed by more), then sleep progressively longer up to a 5ms cap when
    // persistently idle. Cuts the worst-case event-processing latency of a
    // fixed 5ms sleep without the idle-CPU cost of a fixed short sleep. Each
    // sleep is still bounded by the next timer's fire-time, so timers are
    // unaffected.
    let min_idle = Duration::from_micros(50);
    let max_idle = Duration::from_millis(5);
    let mut idle_backoff = min_idle;
    loop {
        if shutdown.load(Ordering::Acquire) {
            break;
        }
        if !daemon.has_refs() {
            // Event loop drained - emit Node's shutdown lifecycle
            // before tearing the shard down so `process.on('beforeExit')`
            // / `process.on('exit')` handlers run. npm (and many CLIs)
            // buffer ALL their output and flush it from an 'exit'
            // handler - without this the script that completed by
            // draining the loop (rather than calling `process.exit()`)
            // prints nothing and never finalizes. A 'beforeExit' handler
            // may schedule new work (a timer / async I/O); if it does,
            // `has_refs()` flips back true and we keep looping (Node
            // re-fires 'beforeExit' each time the loop empties). 'exit'
            // fires exactly once, right before we break.
            emit_lifecycle(shard_idx, daemon, "beforeExit", stdout_hw, stderr_hw);
            if daemon.has_refs() {
                continue;
            }
            emit_lifecycle(shard_idx, daemon, "exit", stdout_hw, stderr_hw);
            has_refs.store(false, Ordering::Release);
            break;
        }
        has_refs.store(true, Ordering::Release);

        let mut did_work = false;
        // An embedded guest `process.exit()` stops THIS SHARD (never the
        // host): set by any dispatch below, checked between drains, breaks
        // the shard loop - which clears `alive` on the way out.
        let mut shard_fatal = false;

        // ---- HTTP events from this shard's mailbox ----
        // Drain a bounded batch per loop tick so a chatty mailbox
        // doesn't starve the local event sources.
        for _ in 0..32 {
            match http_rx.try_recv() {
                Ok(event) => {
                    did_work = true;
                    requests_handled.fetch_add(1, Ordering::Relaxed);
                    let envelope = http_event_to_envelope(&event);
                    shard_fatal |= dispatch_with_panic_isolation(
                        shard_idx, daemon, envelope, "http", stdout_hw, stderr_hw,
                    );
                    let _ = flush_streams(daemon, stdout_hw, stderr_hw);
                    if shard_fatal {
                        break;
                    }
                }
                Err(mpsc::error::TryRecvError::Empty) => break,
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    // Pool dropped its sender; HTTP requests can no
                    // longer reach this shard. Other event sources
                    // may still keep refs alive (timers, workers).
                    break;
                }
            }
        }

        // ---- Timers ----
        if shard_fatal {
            break;
        }
        let fired = daemon.drain_expired_timers();
        for timer_id in fired {
            did_work = true;
            let envelope = serde_json::json!({
                "kind": "timer-fire",
                "timer_id": timer_id,
            });
            shard_fatal |= dispatch_with_panic_isolation(
                shard_idx, daemon, envelope, "timer", stdout_hw, stderr_hw,
            );
            let _ = flush_streams(daemon, stdout_hw, stderr_hw);
            if shard_fatal {
                break;
            }
        }

        // ---- Worker events ----
        if shard_fatal {
            break;
        }
        for _ in 0..256 {
            let Some(evt) = daemon.try_recv_worker_event() else {
                break;
            };
            did_work = true;
            let (envelope, reap_id) = worker_event_to_envelope(&evt);
            shard_fatal |= dispatch_with_panic_isolation(
                shard_idx, daemon, envelope, "worker", stdout_hw, stderr_hw,
            );
            let _ = flush_streams(daemon, stdout_hw, stderr_hw);
            if let Some(id) = reap_id {
                daemon.reap_worker(id);
            }
            if shard_fatal {
                break;
            }
        }

        // ---- Net events ----
        if shard_fatal {
            break;
        }
        for _ in 0..256 {
            let Some(evt) = daemon.try_recv_net_event() else {
                break;
            };
            did_work = true;
            let (envelope, reap_id) = net_event_to_envelope(&evt);
            shard_fatal |= dispatch_with_panic_isolation(
                shard_idx, daemon, envelope, "net", stdout_hw, stderr_hw,
            );
            let _ = flush_streams(daemon, stdout_hw, stderr_hw);
            if let Some(id) = reap_id {
                daemon.mark_net_closed(id);
            }
            if shard_fatal {
                break;
            }
        }

        // ---- Outbound HTTP responses ----
        // Each shard owns its outbound coordinator; responses for
        // requests this shard issued land here. Drain a generous
        // batch per tick - npm install fans out 50+ concurrent
        // requests during dependency resolution, and stalling on
        // queue drain stretches install wall time.
        if shard_fatal {
            break;
        }
        for _ in 0..256 {
            let Some(evt) = daemon.try_recv_http_outbound_response() else {
                break;
            };
            did_work = true;
            let envelope = crate::daemon_envelopes::http_outbound_response_to_envelope(&evt);
            shard_fatal |= dispatch_with_panic_isolation(
                shard_idx,
                daemon,
                envelope,
                "http-response",
                stdout_hw,
                stderr_hw,
            );
            let _ = flush_streams(daemon, stdout_hw, stderr_hw);
            if shard_fatal {
                break;
            }
        }

        // ---- TLS events ----
        if shard_fatal {
            break;
        }
        for _ in 0..256 {
            let Some(evt) = daemon.try_recv_tls_event() else {
                break;
            };
            did_work = true;
            let (envelope, reap_id) = tls_event_to_envelope(&evt);
            shard_fatal |= dispatch_with_panic_isolation(
                shard_idx, daemon, envelope, "tls", stdout_hw, stderr_hw,
            );
            let _ = flush_streams(daemon, stdout_hw, stderr_hw);
            if let Some(id) = reap_id {
                daemon.mark_tls_closed(id);
            }
            if shard_fatal {
                break;
            }
        }

        // ---- dgram events ----
        if shard_fatal {
            break;
        }
        for _ in 0..256 {
            let Some(evt) = daemon.try_recv_dgram_event() else {
                break;
            };
            did_work = true;
            let envelope = dgram_event_to_envelope(&evt);
            shard_fatal |= dispatch_with_panic_isolation(
                shard_idx, daemon, envelope, "dgram", stdout_hw, stderr_hw,
            );
            let _ = flush_streams(daemon, stdout_hw, stderr_hw);
            if shard_fatal {
                break;
            }
        }

        // ---- unix events ----
        #[cfg(unix)]
        for _ in 0..256 {
            if shard_fatal {
                break;
            }
            let Some(evt) = daemon.try_recv_unix_event() else {
                break;
            };
            did_work = true;
            let (envelope, reap_id) = unix_event_to_envelope(&evt);
            shard_fatal |= dispatch_with_panic_isolation(
                shard_idx, daemon, envelope, "unix", stdout_hw, stderr_hw,
            );
            let _ = flush_streams(daemon, stdout_hw, stderr_hw);
            if let Some(id) = reap_id {
                daemon.mark_unix_closed(id);
            }
        }

        // ---- inspector / CDP events ----
        if shard_fatal {
            break;
        }
        for _ in 0..256 {
            let Some(evt) = daemon.try_recv_inspector_event() else {
                break;
            };
            did_work = true;
            if let Some(envelope) = crate::daemon_envelopes::inspector_event_to_envelope(&evt) {
                shard_fatal |= dispatch_with_panic_isolation(
                    shard_idx,
                    daemon,
                    envelope,
                    "inspector",
                    stdout_hw,
                    stderr_hw,
                );
                let _ = flush_streams(daemon, stdout_hw, stderr_hw);
                if shard_fatal {
                    break;
                }
            }
        }
        if shard_fatal {
            break;
        }

        if !did_work {
            // No events this iteration: sleep with adaptive backoff, still
            // bounded by the next timer's fire-time so timers fire on schedule.
            let sleep_dur = daemon
                .next_timer_deadline()
                .map(|d| {
                    d.saturating_duration_since(Instant::now())
                        .min(idle_backoff)
                })
                .unwrap_or(idle_backoff);
            std::thread::sleep(sleep_dur);
            idle_backoff = (idle_backoff * 2).min(max_idle);
        } else {
            // Activity: reset to the fast poll interval.
            idle_backoff = min_idle;
        }
    }

    has_refs.store(false, Ordering::Release);
}

/// Wrap one `dispatch_event` call in `catch_unwind`. A panic inside
/// the JS handler (or any host import called from it) doesn't
/// propagate up the shard thread; we log + carry on with the next
/// event. The HTTP reply (if any) was registered as a pending slot
/// in `DaemonHttp.pending` - when the panicked dispatch fails to
/// call `__host_http_reply`, the HTTP task's `recv_async` waits forever on
/// that req_id. To prevent this, we cancel the pending slot on
/// dispatch error.
///
/// On `ProcessExit`, flushes the shard's stdout/stderr before
/// calling `std::process::exit(code)` - otherwise the user's
/// `console.log` immediately preceding `process.exit()` gets lost
/// in the shard's MemoryOutputPipe.
/// Process-wide policy for a guest `process.exit(code)` reaching a daemon
/// shard's dispatch. `true` (the default, the CLI's contract): the daemon IS
/// the process - flush the shard's streams and `std::process::exit(code)`.
/// `false` (embedders - a database engine hosting daemon packages in its own
/// process): the exit becomes a FATAL SHARD outcome - streams flush, the
/// shard's event loop ends, `shards_alive()` drops - and the HOST process
/// keeps running; the embedder's supervisor decides what restarts or parks.
/// A guest must never be able to take down a host that is not its own.
static EXIT_PROCESS_ON_GUEST_EXIT: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(true);

/// Set the guest-exit policy for every daemon shard in this process. Call
/// once at embedder startup, before spawning pools. See
/// [`EXIT_PROCESS_ON_GUEST_EXIT`].
pub fn set_exit_process_on_guest_exit(exit_process: bool) {
    EXIT_PROCESS_ON_GUEST_EXIT.store(exit_process, Ordering::Release);
}

/// Read the active process-wide guest-exit policy.
pub(crate) fn exit_process_on_guest_exit() -> bool {
    EXIT_PROCESS_ON_GUEST_EXIT.load(Ordering::Acquire)
}

/// Returns `true` when the shard must STOP (embedded guest exit): the
/// caller breaks its event loop, which clears the shard's alive flag.
fn dispatch_with_panic_isolation(
    shard_idx: usize,
    daemon: &mut DaemonRuntime,
    envelope: serde_json::Value,
    kind: &'static str,
    stdout_hw: &mut usize,
    stderr_hw: &mut usize,
) -> bool {
    // Pull req_id out of the envelope BEFORE handing it off, so we
    // can cancel the pending reply slot if dispatch traps. (HTTP-
    // event envelopes carry req_id at the top level.)
    let req_id_for_cancel: Option<i64> = if kind == "http" {
        envelope.get("req_id").and_then(|v| v.as_i64())
    } else {
        None
    };

    let coord = Arc::clone(daemon.http());
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        daemon.dispatch_event(envelope)
    }));
    match result {
        Ok(Ok(())) => false,
        Ok(Err(e)) => {
            // Dispatch returned an error (Trap, fuel exhaust, exit).
            // For ProcessExit, flush captured stdout/stderr from
            // this shard so the user's `console.log` immediately
            // before `process.exit()` reaches the host pipe before
            // anything tears down.
            if let AfterburnerError::ProcessExit(code) = &e {
                let _ = flush_streams(daemon, stdout_hw, stderr_hw);
                if EXIT_PROCESS_ON_GUEST_EXIT.load(Ordering::Acquire) {
                    std::process::exit(*code);
                }
                // Embedded: Node semantics still hold - after
                // `process.exit()` no further events may run in this
                // guest - but the HOST is not the guest's to kill.
                eprintln!(
                    "burn: shard {shard_idx} guest called process.exit({code}); embedded \
                     exit policy: stopping this shard, host process continues"
                );
                if let Some(rid) = req_id_for_cancel {
                    cancel_pending_reply(&coord, rid);
                }
                return true;
            }
            if let AfterburnerError::PermissionDenied(reason) = &e {
                // A trapped host-import permission denial (e.g. a denied
                // `process.exit` under `allow_exit: false`) unwound the
                // guest's wasm stack mid-handler; stop this shard cleanly
                // rather than leaving it running half-dead.
                let _ = flush_streams(daemon, stdout_hw, stderr_hw);
                eprintln!("burn: shard {shard_idx} {kind} fatal permission error: {reason}");
                if let Some(rid) = req_id_for_cancel {
                    cancel_pending_reply(&coord, rid);
                }
                return true;
            }
            eprintln!("burn: shard {shard_idx} {kind} dispatch error: {e}");
            if let Some(rid) = req_id_for_cancel {
                cancel_pending_reply(&coord, rid);
            }
            false
        }
        Err(panic) => {
            eprintln!("burn: shard {shard_idx} {kind} dispatch panicked: {panic:?}");
            if let Some(rid) = req_id_for_cancel {
                cancel_pending_reply(&coord, rid);
            }
            false
        }
    }
}

/// Synthesise a 500 response into a pending reply slot so the HTTP
/// task isn't stuck forever waiting on `__host_http_reply`. Idempotent
/// - `take_reply` returns `None` if the JS already replied.
fn cancel_pending_reply(coord: &Arc<DaemonHttp>, req_id: i64) {
    if let Some(pending) = coord.take_reply(req_id) {
        // Best-effort send of an empty 500. The HTTP side just sees
        // a generic internal-error response.
        pending.sender.send(crate::daemon_http::ReplyEnvelope {
            status: 500,
            headers: Vec::new(),
            body: b"burn: shard dispatch failed".to_vec(),
        });
    }
}

/// Emit a Node process lifecycle event ('beforeExit' / 'exit') into the
/// shard's JS Store, then flush whatever the handler printed. Routed
/// through the same panic-isolated dispatch as timers/HTTP so a throwing
/// handler can't take down the shard thread, and so a `process.exit()`
/// from inside a handler still propagates as `ProcessExit`. This is what
/// makes `process.on('exit')` flushers (npm buffers all its output there)
/// actually run when a script finishes by draining the event loop rather
/// than calling `process.exit()`.
fn emit_lifecycle(
    shard_idx: usize,
    daemon: &mut DaemonRuntime,
    event_name: &'static str,
    stdout_hw: &mut usize,
    stderr_hw: &mut usize,
) {
    let envelope = serde_json::json!({
        "kind": "lifecycle",
        "event_name": event_name,
    });
    // Shutdown path: a ProcessExit here follows the same policy inside the
    // dispatch; the shard is ending either way, so the outcome is dropped.
    let _ = dispatch_with_panic_isolation(
        shard_idx,
        daemon,
        envelope,
        "lifecycle",
        stdout_hw,
        stderr_hw,
    );
    let _ = flush_streams(daemon, stdout_hw, stderr_hw);
}

fn flush_streams(
    daemon: &mut DaemonRuntime,
    stdout_hw: &mut usize,
    stderr_hw: &mut usize,
) -> std::io::Result<()> {
    // Explicit per-shard high-water marks. Each shard's loop owns its own
    // pair of usize and passes them in by &mut. Copy ONLY the bytes past the
    // mark (not the whole cumulative buffer) so a flush is O(new bytes), not
    // O(total output so far). The shard never re-emits already-flushed bytes;
    // stdout from different shards interleaves at line boundaries (best-effort,
    // matches Node's cluster module).
    let new_stdout = daemon.drain_stdout_from(*stdout_hw);
    if !new_stdout.is_empty() {
        let mut so = std::io::stdout().lock();
        so.write_all(&new_stdout)?;
        so.flush()?;
        *stdout_hw += new_stdout.len();
    }
    let new_stderr = daemon.drain_stderr_from(*stderr_hw);
    if !new_stderr.is_empty() {
        let mut se = std::io::stderr().lock();
        se.write_all(&new_stderr)?;
        se.flush()?;
        *stderr_hw += new_stderr.len();
    }
    Ok(())
}

// ----- dispatcher task -----

/// Drain `DaemonHttp.event_rx` in an async loop, RR-route each event
/// to a shard's mailbox. Lives on the nuclei runtime; cancelled by
/// the pool's `Drop`.
async fn run_dispatcher(
    coord: Arc<DaemonHttp>,
    shard_senders: Vec<mpsc::Sender<DaemonEvent>>,
    shard_alives: Vec<Arc<AtomicBool>>,
    shard_request_counters: Vec<Arc<AtomicUsize>>,
    shutdown: Arc<AtomicBool>,
) {
    let n = shard_senders.len();
    if n == 0 {
        return;
    }
    let next = AtomicUsize::new(0);

    loop {
        if shutdown.load(Ordering::Acquire) {
            break;
        }
        // Park on the event channel instead of busy-polling. The
        // timeout re-checks `shutdown` periodically without adding
        // routing latency: an event arriving mid-park wakes this
        // future immediately.
        let event =
            match nuclei::time::timeout(Duration::from_millis(250), coord.recv_async_event()).await
            {
                Ok(Some(event)) => event,
                Ok(None) => break,         // all senders dropped - shutting down
                Err(_elapsed) => continue, // tick: re-check shutdown, keep parking
            };
        let start = next.fetch_add(1, Ordering::Relaxed) % n;
        let mut sent = false;
        // `Option`-wrapped so a failed `try_send` can hand the event back
        // without a clone; the borrow checker can't correlate a plain
        // moved-and-maybe-reinitialized binding with the `sent` flag
        // across the loop's `break`, but `Option::take` makes each
        // iteration's move/reinit explicit.
        let mut pending = Some(event);
        for offset in 0..n {
            let idx = (start + offset) % n;
            if !shard_alives[idx].load(Ordering::Acquire) {
                continue;
            }
            let Some(event) = pending.take() else {
                break;
            };
            match shard_senders[idx].try_send(event) {
                Ok(()) => {
                    // Counter increments inside the shard's
                    // own loop on receipt; we don't double-
                    // count here.
                    let _ = &shard_request_counters; // keep alive
                    sent = true;
                    break;
                }
                Err(mpsc::error::TrySendError::Full(ev)) => {
                    pending = Some(ev);
                    continue;
                }
                Err(mpsc::error::TrySendError::Closed(ev)) => {
                    pending = Some(ev);
                    continue;
                }
            }
        }
        if !sent {
            // All shards full or down - fall back to async
            // send on the originally-chosen shard so we
            // backpressure rather than drop.
            let idx = start;
            if shard_alives[idx].load(Ordering::Acquire)
                && let Some(event) = pending
            {
                let _ = shard_senders[idx].send(event).await;
            }
            // If all are down: silently drop. Caller's HTTP
            // task observes a stuck reply slot and times out.
        }
    }
}
