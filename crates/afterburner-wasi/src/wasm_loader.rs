// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 vertexclique
// Licensed under the Business Source License 1.1.
// Change Date: 10 years after this version's release. Change License: Apache-2.0.

//! `WebAssembly.*` loader - host-side wasmtime sub-runner.
//!
//! Burn already runs inside wasmtime (the QuickJS plugin); this
//! module lets user JS load **additional** WebAssembly modules at
//! runtime and call into them. With this in place every npm package
//! that ships a pre-compiled `.wasm` file (sql.js, `@jsquash/*`,
//! libheif-js, etc.) becomes loadable through standard
//! `WebAssembly.compile` / `WebAssembly.instantiate` calls - no
//! per-package shadow code required.
//!
//! ## Scope (v1)
//!
//! * `WebAssembly.compile(bytes)` - returns an opaque `Module` id.
//! * `WebAssembly.instantiate(module, importObject?)` - returns an
//!   opaque `Instance` id.
//! * `instance.exports.<name>(...)` - call any exported function with
//!   primitive args (i32/i64/f32/f64).
//! * `instance.exports.memory` - `WebAssembly.Memory` proxy whose
//!   `.buffer` is a `Uint8Array` snapshot of the linear memory (read +
//!   write through dedicated host imports).
//! * `wasi_snapshot_preview1` imports are auto-supplied when the
//!   module asks for them, using `wasmtime-wasi`'s preview1 shim
//!   (no host filesystem access - the WASI ctx is sealed).
//!
//! ## Not part of v1
//!
//! * **User-defined JS imports.** Modules that import functions
//!   from arbitrary JS namespaces (e.g. emscripten's `env.*`) won't
//!   instantiate - bridging JS callbacks back through wasmtime is
//!   non-trivial. v1 surfaces a clear `import not satisfied: <name>`
//!   error so callers know which piece is missing.
//! * **Tables / Globals.** Polyfill stubs them; not exposed yet.
//! * **`compileStreaming` / `instantiateStreaming`.** No `Response`
//!   in burn (no DOM); callers fetch bytes manually first.
//!
//! ## Threading
//!
//! Lock-free registry like the rest of the codebase: HopscotchMap
//! keyed by u64. wasmtime's Module + Store are `Send`; we hold an
//! `Arc<wasmtime::Engine>` shared across all loads (Engines are
//! cheap to clone and meant to be reused).

use afterburner_core::{AfterburnerError, FsAccess, Manifold, Result};
use kovan_map::HopscotchMap;
use parking_lot_proxy::PerInstanceLock;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Instant;
use wasmtime::{
    Engine, Func, Instance, MemoryTypeBuilder, Module, ResourceLimiter, Store, StoreLimits,
    StoreLimitsBuilder, Trap, Val, ValType,
};

pub type ModuleId = u64;
pub type InstanceId = u64;

/// Maximum bytes of linear memory we'll let a single sub-instance
/// allocate when `FuelGauge::memory_bytes` is unset. Users can grow
/// up to this; beyond it, `memory.grow` returns -1. Defends against
/// runaway allocations from misbehaving modules.
pub const DEFAULT_MAX_MEMORY: usize = 256 * 1024 * 1024;
/// Maximum compiled modules held concurrently by one `WasmLoader`.
pub const MAX_MODULES: usize = 256;
/// Maximum live instances held concurrently by one `WasmLoader`.
pub const MAX_INSTANCES: usize = 256;
/// Maximum standalone memories, tables, or globals per `WasmLoader`.
pub const MAX_STANDALONE_RESOURCES: usize = 256;
/// Maximum elements per table inside a sub-store (generous enough for large
/// C++/Emscripten modules while still bounding runaway table growth).
const MAX_TABLE_ELEMENTS: usize = 100_000;
/// Maximum pages for a 32-bit WebAssembly linear memory (`65536 * 64 KiB = 4 GiB`).
const MAX_WASM32_PAGES: u32 = 65_536;

/// Outer execution budget forwarded from `HostState` / `Caller` into a
/// sub-Store call (`instantiate`, `call_export`, `run_wasi`).
#[derive(Debug, Clone, Copy, Default)]
pub struct ExecBudget {
    pub fuel: Option<u64>,
    pub deadline: Option<Instant>,
}

/// Shared aggregate `ResourceLimiter` attached to every sub-Store and
/// standalone resource Store owned by a `WasmLoader`. Charges all linear
/// memory allocations and growths against a single `Arc<AtomicUsize>` cap
/// (`max_memory_bytes`) and refunds this store's bytes automatically on
/// `Drop` (or on `memory_grow_failed`), eliminating cross-store memory
/// amplification and standalone grow/drop accounting races.
struct AggregateLimiter {
    inner: StoreLimits,
    shared_bytes: Arc<AtomicUsize>,
    max_memory_bytes: usize,
    store_bytes: usize,
    last_reserved: usize,
}

impl AggregateLimiter {
    fn new(shared_bytes: Arc<AtomicUsize>, max_memory_bytes: usize) -> Self {
        Self {
            inner: StoreLimitsBuilder::new()
                .memory_size(max_memory_bytes)
                .table_elements(MAX_TABLE_ELEMENTS)
                .instances(16)
                .memories(16)
                .tables(16)
                .build(),
            shared_bytes,
            max_memory_bytes,
            store_bytes: 0,
            last_reserved: 0,
        }
    }

    /// Immediately refund all bytes currently held by this store to
    /// `shared_bytes`. Idempotent: subsequent `Drop` sees `store_bytes == 0`.
    /// Needed because `HopscotchMap::remove` defers dropping its internal
    /// `Arc` copy until epoch reclamation.
    fn release_all(&mut self) {
        let bytes = std::mem::take(&mut self.store_bytes);
        if bytes > 0 {
            self.shared_bytes.fetch_sub(bytes, Ordering::AcqRel);
        }
    }
}

impl Drop for AggregateLimiter {
    fn drop(&mut self) {
        self.release_all();
    }
}

impl ResourceLimiter for AggregateLimiter {
    fn memory_growing(
        &mut self,
        current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        self.last_reserved = 0;
        if !self.inner.memory_growing(current, desired, maximum)? {
            return Ok(false);
        }
        let delta = desired.saturating_sub(current);
        if delta == 0 {
            return Ok(true);
        }
        loop {
            let cur = self.shared_bytes.load(Ordering::Acquire);
            let Some(next) = cur.checked_add(delta) else {
                return Ok(false);
            };
            if next > self.max_memory_bytes {
                return Ok(false);
            }
            if self
                .shared_bytes
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                self.store_bytes = self.store_bytes.saturating_add(delta);
                self.last_reserved = delta;
                return Ok(true);
            }
        }
    }

    fn memory_grow_failed(&mut self, error: wasmtime::Error) -> wasmtime::Result<()> {
        let refund = std::mem::take(&mut self.last_reserved);
        if refund > 0 {
            self.store_bytes = self.store_bytes.saturating_sub(refund);
            self.shared_bytes.fetch_sub(refund, Ordering::AcqRel);
        }
        self.inner.memory_grow_failed(error)
    }

    fn table_growing(
        &mut self,
        current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        self.inner.table_growing(current, desired, maximum)
    }

    fn table_grow_failed(&mut self, error: wasmtime::Error) -> wasmtime::Result<()> {
        self.inner.table_grow_failed(error)
    }

    fn instances(&self) -> usize {
        self.inner.instances()
    }

    fn tables(&self) -> usize {
        self.inner.tables()
    }

    fn memories(&self) -> usize {
        self.inner.memories()
    }
}

/// Per-sub-store data carrying the shared aggregate `ResourceLimiter`.
struct SubStoreData {
    limits: AggregateLimiter,
}

/// Per-WASI-sub-store data carrying the WASI preview1 context and the shared
/// aggregate `ResourceLimiter`.
struct WasiSubStoreData {
    wasi: afterburner_wasi_host::p1::WasiP1Ctx,
    limits: AggregateLimiter,
}

/// Compiled-module entry kept in the registry. `Module` is a
/// reference-counted wasmtime artifact, cheap to clone.
#[derive(Clone)]
struct CompiledModule {
    module: Module,
}

/// Per-instance state. Cloning is intentionally not `Clone`-derive -
/// instances aren't meant to be duplicated; we wrap in `Arc<Mutex>`
/// so multiple JS calls into the same instance serialize.
struct LoadedInstance {
    /// Each instance gets its own Store. Sharing across instances
    /// would entangle their lifetimes; per-instance Stores match the
    /// JS-side intuition that `Instance` is a fresh sandbox.
    store: PerInstanceLock<StoreState>,
    instance: Instance,
}

/// Held inside the per-instance lock so we can mutate the Store
/// without aliasing across calls.
struct StoreState {
    store: Store<SubStoreData>,
}

#[derive(Debug, Clone)]
pub struct ExportInfo {
    pub name: String,
    /// `"function"`, `"memory"`, `"table"`, `"global"`. Polyfill
    /// uses this to decide whether to wrap as a callable, a Memory,
    /// or to skip (table/global aren't surfaced in v1).
    pub kind: String,
    /// For functions: number of params. Polyfill exposes a wrapper
    /// that accepts that many positional args.
    pub param_count: u32,
    /// For functions: number of results.
    pub result_count: u32,
}

#[derive(Debug, Clone)]
pub struct ImportInfo {
    pub module: String,
    pub name: String,
    pub kind: String,
}

pub struct WasmLoader {
    engine: Engine,
    /// Shared epoch clock owned by the parent `WasmCombustor`'s governed
    /// ticker (when `spawn_epoch_ticker` is enabled). `None` when the embedder
    /// drives epochs itself or when constructed standalone.
    epoch_clock: Option<Arc<crate::chamber::EpochClock>>,
    max_memory_bytes: usize,
    /// `true` when `engine` was built with `consume_fuel`: a fuel budget is
    /// then enforced exactly, and a call without one runs on `u64::MAX` fuel.
    metered: bool,
    /// Tables and counters, created on first use so a loader that never
    /// runs nested WebAssembly (most per-call loaders) allocates none.
    state: OnceLock<LoaderState>,
}

struct LoaderState {
    /// Shared aggregate linear-memory byte counter enforced across every
    /// sub-Store (instances, WASI runs, and standalone memories).
    allocated_memory_bytes: Arc<AtomicUsize>,
    next_module_id: AtomicU64,
    next_instance_id: AtomicU64,
    module_count: AtomicUsize,
    instance_count: AtomicUsize,
    modules: HopscotchMap<ModuleId, CompiledModule>,
    instances: HopscotchMap<InstanceId, Arc<LoadedInstance>>,
    /// Standalone WebAssembly resources - `new WebAssembly.Memory(...)`,
    /// `new WebAssembly.Table(...)`, `new WebAssembly.Global(...)`.
    /// Each one owns its own `Store<SubStoreData>` because wasmtime resources
    /// can't be moved between stores. The JS-side wrapper holds the
    /// id and operates via the per-kind `standalone_*` methods.
    standalone: StandaloneRegistry,
}

impl LoaderState {
    fn new() -> Self {
        Self {
            allocated_memory_bytes: Arc::new(AtomicUsize::new(0)),
            next_module_id: AtomicU64::new(1),
            next_instance_id: AtomicU64::new(1),
            module_count: AtomicUsize::new(0),
            instance_count: AtomicUsize::new(0),
            modules: HopscotchMap::new(),
            instances: HopscotchMap::new(),
            standalone: StandaloneRegistry {
                next_id: AtomicU64::new(1),
                memory_count: AtomicUsize::new(0),
                table_count: AtomicUsize::new(0),
                global_count: AtomicUsize::new(0),
                memories: HopscotchMap::new(),
                tables: HopscotchMap::new(),
                globals: HopscotchMap::new(),
            },
        }
    }
}

struct StandaloneRegistry {
    next_id: AtomicU64,
    memory_count: AtomicUsize,
    table_count: AtomicUsize,
    global_count: AtomicUsize,
    memories: HopscotchMap<u64, Arc<PerInstanceLock<StandaloneMemory>>>,
    tables: HopscotchMap<u64, Arc<PerInstanceLock<StandaloneTable>>>,
    globals: HopscotchMap<u64, Arc<PerInstanceLock<StandaloneGlobal>>>,
}

struct StandaloneMemory {
    store: Store<SubStoreData>,
    memory: wasmtime::Memory,
}

struct StandaloneTable {
    store: Store<SubStoreData>,
    table: wasmtime::Table,
}

struct StandaloneGlobal {
    store: Store<SubStoreData>,
    global: wasmtime::Global,
}

impl Default for WasmLoader {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for WasmLoader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WasmLoader").finish_non_exhaustive()
    }
}

/// Process-global fallback wasmtime Engines for standalone loaders (built
/// outside `WasmCombustor`), `[unmetered, metered]`. Neither spawns a
/// background thread. The unmetered one runs epoch interruption only (no
/// per-basic-block `consume_fuel`); the metered one backs
/// [`WasmLoader::metered`].
static SHARED_ENGINES: [OnceLock<Engine>; 2] = [OnceLock::new(), OnceLock::new()];

fn shared_default_engine(metered: bool) -> Engine {
    SHARED_ENGINES[usize::from(metered)]
        .get_or_init(|| {
            let mut cfg = crate::wasm_engine::base_config();
            // Without `consume_fuel` tight nested loops stay near native
            // speed; `wasm_threads(false)` matches `wasm_engine.rs` so shared
            // memories cannot bypass `ResourceLimiter` and
            // `memory.atomic.wait` cannot bypass epoch deadlines.
            cfg.epoch_interruption(true)
                .consume_fuel(metered)
                .cranelift_opt_level(wasmtime::OptLevel::Speed)
                .wasm_threads(false);
            Engine::new(&cfg).expect("wasmtime engine with base config and epoch interruption")
        })
        .clone()
}

/// Arm a nested store for one call. A metered loader enforces `budget.fuel`
/// exactly through wasmtime fuel; the epoch deadline only carries the
/// wall-clock timeout. An unmetered loader has no fuel to give, so a fuel
/// budget it cannot enforce fails loud instead of being dropped.
fn arm_store_budget<T: 'static>(
    store: &mut Store<T>,
    epoch_clock: Option<&crate::chamber::EpochClock>,
    metered: bool,
    budget: ExecBudget,
) -> Result<()> {
    match (metered, budget.fuel) {
        (true, Some(0)) => return Err(AfterburnerError::FuelExhausted),
        (true, fuel) => store
            .set_fuel(fuel.unwrap_or(u64::MAX))
            .map_err(|e| AfterburnerError::Engine(format!("set_fuel: {e}")))?,
        (false, Some(_)) => {
            return Err(AfterburnerError::Engine(
                "this WebAssembly loader does not meter fuel; build it with WasmLoader::metered to pass a fuel budget".into(),
            ));
        }
        (false, None) => {}
    }

    store.epoch_deadline_trap();
    if let Some(deadline) = budget.deadline {
        let now = Instant::now();
        let remaining = deadline.saturating_duration_since(now);
        if remaining.is_zero() {
            return Err(AfterburnerError::Timeout);
        }
        let ticks = crate::chamber::deadline_ticks(epoch_clock, remaining, now);
        store.set_epoch_deadline(ticks);
    } else {
        store.set_epoch_deadline(u64::MAX / 2);
    }
    Ok(())
}

/// Exact fuel the call burned: the budget it was armed with minus what is
/// left. `0` when no fuel budget was set.
fn consumed_fuel<T>(store: &Store<T>, budget: ExecBudget) -> u64 {
    let Some(limit) = budget.fuel else {
        return 0;
    };
    limit.saturating_sub(store.get_fuel().unwrap_or(0))
}

fn find_trap(e: &wasmtime::Error) -> Option<Trap> {
    if let Some(t) = e.downcast_ref::<Trap>() {
        return Some(*t);
    }
    for cause in e.chain() {
        if let Some(t) = cause.downcast_ref::<Trap>() {
            return Some(*t);
        }
    }
    None
}

fn classify_sub_error(e: wasmtime::Error, msg_prefix: &str) -> AfterburnerError {
    if let Some(t) = find_trap(&e) {
        match t {
            Trap::OutOfFuel => return AfterburnerError::FuelExhausted,
            Trap::Interrupt => return AfterburnerError::Timeout,
            _ => {}
        }
    }
    let full = format!("{e:#}");
    if full.contains("memory minimum size")
        || full.contains("memory size")
        || full.contains("failed to allocate memory")
    {
        return AfterburnerError::MemoryLimit;
    }
    AfterburnerError::Host(format!("{msg_prefix}: {e}"))
}

impl WasmLoader {
    pub fn new() -> Self {
        Self::with_max_memory(None)
    }

    pub fn with_max_memory(memory_bytes: Option<usize>) -> Self {
        Self::with_engine(shared_default_engine(false), None, memory_bytes, false)
    }

    /// A standalone loader whose calls can carry an [`ExecBudget::fuel`]
    /// budget, enforced exactly. Loaders from [`Self::new`] and
    /// [`Self::with_max_memory`] run without fuel accounting (faster tight
    /// loops) and return an error when handed one.
    pub fn metered(memory_bytes: Option<usize>) -> Self {
        Self::with_engine(shared_default_engine(true), None, memory_bytes, true)
    }

    /// Construct a `WasmLoader` bound to an existing `Engine` and optional
    /// [`crate::chamber::EpochClock`] (used by `WasmCombustor` so nested
    /// modules inherit `WasmConfig::parallel_compilation`,
    /// `spawn_epoch_ticker`, and `ticker_governance`).
    pub(crate) fn with_engine(
        engine: Engine,
        epoch_clock: Option<Arc<crate::chamber::EpochClock>>,
        memory_bytes: Option<usize>,
        metered: bool,
    ) -> Self {
        Self {
            engine,
            epoch_clock,
            max_memory_bytes: memory_bytes.unwrap_or(DEFAULT_MAX_MEMORY),
            metered,
            state: OnceLock::new(),
        }
    }

    fn state(&self) -> &LoaderState {
        self.state.get_or_init(LoaderState::new)
    }

    fn lookup_module(&self, id: ModuleId) -> Option<CompiledModule> {
        self.state.get()?.modules.get(&id)
    }

    fn lookup_instance(&self, id: InstanceId) -> Option<Arc<LoadedInstance>> {
        self.state.get()?.instances.get(&id)
    }

    fn lookup_standalone_memory(&self, id: u64) -> Option<Arc<PerInstanceLock<StandaloneMemory>>> {
        self.state.get()?.standalone.memories.get(&id)
    }

    fn lookup_standalone_table(&self, id: u64) -> Option<Arc<PerInstanceLock<StandaloneTable>>> {
        self.state.get()?.standalone.tables.get(&id)
    }

    fn lookup_standalone_global(&self, id: u64) -> Option<Arc<PerInstanceLock<StandaloneGlobal>>> {
        self.state.get()?.standalone.globals.get(&id)
    }

    /// The `Engine` used to compile and execute nested WebAssembly modules.
    /// Callers driving epochs manually can call `loader.engine().increment_epoch()`.
    pub fn engine(&self) -> &Engine {
        &self.engine
    }

    fn new_aggregate_limiter(&self) -> AggregateLimiter {
        AggregateLimiter::new(
            Arc::clone(&self.state().allocated_memory_bytes),
            self.max_memory_bytes,
        )
    }

    fn new_sub_store(&self) -> Store<SubStoreData> {
        let mut store = Store::new(
            &self.engine,
            SubStoreData {
                limits: self.new_aggregate_limiter(),
            },
        );
        store.limiter(|s| &mut s.limits);
        store.set_epoch_deadline(u64::MAX / 2);
        store
    }

    /// Compile `bytes` into a `Module`. The id stays valid until
    /// the loader drops or `drop_module` runs.
    pub fn compile(&self, bytes: &[u8]) -> Result<ModuleId> {
        let prev = self.state().module_count.fetch_add(1, Ordering::AcqRel);
        if prev >= MAX_MODULES {
            self.state().module_count.fetch_sub(1, Ordering::AcqRel);
            return Err(AfterburnerError::Host(format!(
                "WebAssembly.compile: max modules ({MAX_MODULES}) exceeded"
            )));
        }
        let module = match Module::from_binary(&self.engine, bytes) {
            Ok(m) => m,
            Err(e) => {
                self.state().module_count.fetch_sub(1, Ordering::AcqRel);
                return Err(AfterburnerError::Host(format!("WebAssembly.compile: {e}")));
            }
        };
        let id = self.state().next_module_id.fetch_add(1, Ordering::Relaxed);
        self.state().modules.insert(id, CompiledModule { module });
        Ok(id)
    }

    pub fn drop_module(&self, id: ModuleId) {
        if self
            .state
            .get()
            .and_then(|s| s.modules.remove(&id))
            .is_some()
        {
            self.state().module_count.fetch_sub(1, Ordering::AcqRel);
        }
    }

    pub fn module_exports(&self, id: ModuleId) -> Result<Vec<ExportInfo>> {
        let entry = self
            .lookup_module(id)
            .ok_or_else(|| AfterburnerError::Host(format!("WebAssembly: unknown module {id}")))?;
        Ok(entry
            .module
            .exports()
            .map(|exp| {
                let (kind, param_count, result_count) = match exp.ty() {
                    wasmtime::ExternType::Func(ft) => (
                        "function",
                        ft.params().count() as u32,
                        ft.results().count() as u32,
                    ),
                    wasmtime::ExternType::Memory(_) => ("memory", 0, 0),
                    wasmtime::ExternType::Table(_) => ("table", 0, 0),
                    wasmtime::ExternType::Global(_) => ("global", 0, 0),
                    _ => ("unknown", 0, 0),
                };
                ExportInfo {
                    name: exp.name().to_string(),
                    kind: kind.to_string(),
                    param_count,
                    result_count,
                }
            })
            .collect())
    }

    pub fn module_imports(&self, id: ModuleId) -> Result<Vec<ImportInfo>> {
        let entry = self
            .lookup_module(id)
            .ok_or_else(|| AfterburnerError::Host(format!("WebAssembly: unknown module {id}")))?;
        Ok(entry
            .module
            .imports()
            .map(|imp| {
                let kind = match imp.ty() {
                    wasmtime::ExternType::Func(_) => "function",
                    wasmtime::ExternType::Memory(_) => "memory",
                    wasmtime::ExternType::Table(_) => "table",
                    wasmtime::ExternType::Global(_) => "global",
                    _ => "unknown",
                };
                ImportInfo {
                    module: imp.module().to_string(),
                    name: imp.name().to_string(),
                    kind: kind.to_string(),
                }
            })
            .collect())
    }

    /// Instantiate a module with default (unbounded) execution budget.
    pub fn instantiate(&self, module_id: ModuleId) -> Result<InstanceId> {
        self.instantiate_with_budget(module_id, ExecBudget::default())
            .0
    }

    /// Instantiate a module enforcing `StoreLimits`, fuel, and epoch deadline.
    /// Returns `(result, fuel_consumed)` so the caller can debit the outer Store.
    pub fn instantiate_with_budget(
        &self,
        module_id: ModuleId,
        budget: ExecBudget,
    ) -> (Result<InstanceId>, u64) {
        let module_entry = match self.lookup_module(module_id) {
            Some(m) => m,
            None => {
                return (
                    Err(AfterburnerError::Host(format!(
                        "WebAssembly: unknown module {module_id}"
                    ))),
                    0,
                );
            }
        };
        let prev = self.state().instance_count.fetch_add(1, Ordering::AcqRel);
        if prev >= MAX_INSTANCES {
            self.state().instance_count.fetch_sub(1, Ordering::AcqRel);
            return (
                Err(AfterburnerError::Host(format!(
                    "WebAssembly.instantiate: max instances ({MAX_INSTANCES}) exceeded"
                ))),
                0,
            );
        }

        let mut store = self.new_sub_store();
        if let Err(e) = arm_store_budget(
            &mut store,
            self.epoch_clock.as_deref(),
            self.metered,
            budget,
        ) {
            self.state().instance_count.fetch_sub(1, Ordering::AcqRel);
            return (Err(e), 0);
        }

        let imports: Vec<wasmtime::Extern> = Vec::new();
        let instance = match Instance::new(&mut store, &module_entry.module, &imports) {
            Ok(inst) => inst,
            Err(e) => {
                let used = consumed_fuel(&store, budget);
                self.state().instance_count.fetch_sub(1, Ordering::AcqRel);
                let classified = classify_sub_error(e, "WebAssembly.instantiate");
                let err = match classified {
                    AfterburnerError::Host(msg) => AfterburnerError::Host(format!(
                        "{msg}. \
                         Burn's WASM loader v1 doesn't supply user-defined imports yet \
                         - modules with `(import \"x\" \"y\")` need to be re-built \
                         without imports, or wait for the next loader release."
                    )),
                    other => other,
                };
                return (Err(err), used);
            }
        };
        let used = consumed_fuel(&store, budget);

        let id = self
            .state()
            .next_instance_id
            .fetch_add(1, Ordering::Relaxed);
        let loaded = Arc::new(LoadedInstance {
            store: PerInstanceLock::new(StoreState { store }),
            instance,
        });
        self.state().instances.insert(id, loaded);
        (Ok(id), used)
    }

    pub fn drop_instance(&self, id: InstanceId) {
        if let Some(loaded) = self.state.get().and_then(|s| s.instances.remove(&id)) {
            loaded.store.lock().store.data_mut().limits.release_all();
            self.state().instance_count.fetch_sub(1, Ordering::AcqRel);
        }
    }

    /// Call an exported function on an instance with default budget.
    pub fn call_export(
        &self,
        instance_id: InstanceId,
        export_name: &str,
        args: Vec<WasmValue>,
    ) -> Result<Vec<WasmValue>> {
        self.call_export_with_budget(instance_id, export_name, args, ExecBudget::default())
            .0
    }

    /// Call an exported function on an instance, forwarding the outer fuel and
    /// deadline into the sub-Store and returning `(result, fuel_consumed)`.
    pub fn call_export_with_budget(
        &self,
        instance_id: InstanceId,
        export_name: &str,
        args: Vec<WasmValue>,
        budget: ExecBudget,
    ) -> (Result<Vec<WasmValue>>, u64) {
        let inst = match self.lookup_instance(instance_id) {
            Some(i) => i,
            None => {
                return (
                    Err(AfterburnerError::Host(format!(
                        "WebAssembly: unknown instance {instance_id}"
                    ))),
                    0,
                );
            }
        };
        let mut state = inst.store.lock();
        let func = match inst.instance.get_func(&mut state.store, export_name) {
            Some(f) => f,
            None => {
                return (
                    Err(AfterburnerError::Host(format!(
                        "WebAssembly: export `{export_name}` not found or not a function"
                    ))),
                    0,
                );
            }
        };
        let ty = func.ty(&state.store);

        // Validate arg count + types up-front so we surface a clean
        // error instead of wasmtime's lower-level message.
        let expected_params: Vec<ValType> = ty.params().collect();
        if expected_params.len() != args.len() {
            return (
                Err(AfterburnerError::Host(format!(
                    "WebAssembly: `{export_name}` expects {} arg(s), got {}",
                    expected_params.len(),
                    args.len()
                ))),
                0,
            );
        }
        let wasmtime_args: Vec<Val> = match args
            .iter()
            .zip(expected_params.iter())
            .map(|(arg, ty)| arg.coerce(ty))
            .collect::<Result<Vec<_>>>()
        {
            Ok(a) => a,
            Err(e) => return (Err(e), 0),
        };

        if let Err(e) = arm_store_budget(
            &mut state.store,
            self.epoch_clock.as_deref(),
            self.metered,
            budget,
        ) {
            return (Err(e), 0);
        }

        let result_count = ty.results().count();
        let mut results = vec![Val::I32(0); result_count];
        let call_res = func.call(&mut state.store, &wasmtime_args, &mut results);
        let used = consumed_fuel(&state.store, budget);
        match call_res {
            Ok(()) => (
                results
                    .into_iter()
                    .map(WasmValue::from_val)
                    .collect::<Result<Vec<_>>>(),
                used,
            ),
            Err(e) => (
                Err(classify_sub_error(
                    e,
                    &format!("WebAssembly: `{export_name}` trapped"),
                )),
                used,
            ),
        }
    }

    /// Read `len` bytes from the instance's exported `memory` at
    /// `offset`. v1 only supports memories named `memory` (the
    /// emscripten / Rust default). Multi-memory modules fail with
    /// a clear error.
    pub fn memory_read(&self, instance_id: InstanceId, offset: u32, len: u32) -> Result<Vec<u8>> {
        let inst = self.lookup_instance(instance_id).ok_or_else(|| {
            AfterburnerError::Host(format!("WebAssembly: unknown instance {instance_id}"))
        })?;
        let mut state = inst.store.lock();
        let mem = inst
            .instance
            .get_memory(&mut state.store, "memory")
            .ok_or_else(|| {
                AfterburnerError::Host("WebAssembly: instance does not export `memory`".into())
            })?;
        let data = mem.data(&state.store);
        let start = offset as usize;
        let end = start.checked_add(len as usize).ok_or_else(|| {
            AfterburnerError::Host("WebAssembly.memory.read: offset+len overflow".into())
        })?;
        if end > data.len() {
            return Err(AfterburnerError::Host(format!(
                "WebAssembly.memory.read: range {start}..{end} exceeds memory size {}",
                data.len()
            )));
        }
        Ok(data[start..end].to_vec())
    }

    pub fn memory_write(&self, instance_id: InstanceId, offset: u32, bytes: &[u8]) -> Result<()> {
        let inst = self.lookup_instance(instance_id).ok_or_else(|| {
            AfterburnerError::Host(format!("WebAssembly: unknown instance {instance_id}"))
        })?;
        let mut state = inst.store.lock();
        let mem = inst
            .instance
            .get_memory(&mut state.store, "memory")
            .ok_or_else(|| {
                AfterburnerError::Host("WebAssembly: instance does not export `memory`".into())
            })?;
        let data = mem.data_mut(&mut state.store);
        let start = offset as usize;
        let end = start.checked_add(bytes.len()).ok_or_else(|| {
            AfterburnerError::Host("WebAssembly.memory.write: offset+len overflow".into())
        })?;
        if end > data.len() {
            return Err(AfterburnerError::Host(format!(
                "WebAssembly.memory.write: range {start}..{end} exceeds memory size {}",
                data.len()
            )));
        }
        data[start..end].copy_from_slice(bytes);
        Ok(())
    }

    pub fn memory_size(&self, instance_id: InstanceId) -> Result<u64> {
        let inst = self.lookup_instance(instance_id).ok_or_else(|| {
            AfterburnerError::Host(format!("WebAssembly: unknown instance {instance_id}"))
        })?;
        let mut state = inst.store.lock();
        let mem = inst
            .instance
            .get_memory(&mut state.store, "memory")
            .ok_or_else(|| {
                AfterburnerError::Host("WebAssembly: instance does not export `memory`".into())
            })?;
        Ok(mem.data(&state.store).len() as u64)
    }

    /// Grow an *exported* memory by `delta_pages` (one page = 64 KiB).
    /// Returns the previous size in pages, or -1 on failure (e.g. the
    /// memory's `maximum` is exceeded). Same contract as the JS
    /// `WebAssembly.Memory.prototype.grow` spec.
    pub fn memory_grow(&self, instance_id: InstanceId, delta_pages: u32) -> Result<i64> {
        let inst = self.lookup_instance(instance_id).ok_or_else(|| {
            AfterburnerError::Host(format!("WebAssembly: unknown instance {instance_id}"))
        })?;
        let mut state = inst.store.lock();
        let mem = inst
            .instance
            .get_memory(&mut state.store, "memory")
            .ok_or_else(|| {
                AfterburnerError::Host("WebAssembly: instance does not export `memory`".into())
            })?;
        match mem.grow(&mut state.store, delta_pages as u64) {
            Ok(prev) => Ok(prev as i64),
            Err(_) => Ok(-1),
        }
    }

    /// Read or grow an exported *global*. `set` returns `Ok(())` on
    /// success, an error if the global is immutable or wrong type.
    /// `get` returns the value as a [`WasmValue`].
    pub fn global_get(&self, instance_id: InstanceId, name: &str) -> Result<WasmValue> {
        let inst = self.lookup_instance(instance_id).ok_or_else(|| {
            AfterburnerError::Host(format!("WebAssembly: unknown instance {instance_id}"))
        })?;
        let mut state = inst.store.lock();
        let g = inst
            .instance
            .get_global(&mut state.store, name)
            .ok_or_else(|| {
                AfterburnerError::Host(format!(
                    "WebAssembly: instance does not export global `{name}`"
                ))
            })?;
        let val = g.get(&mut state.store);
        Ok(match val {
            Val::I32(v) => WasmValue::I32(v),
            Val::I64(v) => WasmValue::I64(v),
            Val::F32(v) => WasmValue::F32(f32::from_bits(v)),
            Val::F64(v) => WasmValue::F64(f64::from_bits(v)),
            _ => {
                return Err(AfterburnerError::Host(format!(
                    "WebAssembly.Global: unsupported value type for `{name}`"
                )));
            }
        })
    }

    pub fn global_set(&self, instance_id: InstanceId, name: &str, value: WasmValue) -> Result<()> {
        let inst = self.lookup_instance(instance_id).ok_or_else(|| {
            AfterburnerError::Host(format!("WebAssembly: unknown instance {instance_id}"))
        })?;
        let mut state = inst.store.lock();
        let g = inst
            .instance
            .get_global(&mut state.store, name)
            .ok_or_else(|| {
                AfterburnerError::Host(format!(
                    "WebAssembly: instance does not export global `{name}`"
                ))
            })?;
        let ty = g.ty(&state.store).content().clone();
        let coerced = value.coerce(&ty)?;
        g.set(&mut state.store, coerced)
            .map_err(|e| AfterburnerError::Host(format!("WebAssembly.Global.set: {e}")))
    }

    /// Table size (number of slots).
    pub fn table_size(&self, instance_id: InstanceId, name: &str) -> Result<u32> {
        let inst = self.lookup_instance(instance_id).ok_or_else(|| {
            AfterburnerError::Host(format!("WebAssembly: unknown instance {instance_id}"))
        })?;
        let mut state = inst.store.lock();
        let t = inst
            .instance
            .get_table(&mut state.store, name)
            .ok_or_else(|| {
                AfterburnerError::Host(format!(
                    "WebAssembly: instance does not export table `{name}`"
                ))
            })?;
        Ok(t.size(&state.store) as u32)
    }

    /// Get a table slot as a JSON-encoded reference descriptor
    /// (`{"kind":"funcref","null":true|false}` for funcref tables).
    /// JS callers compare against the spec's `null` sentinel - we
    /// don't yet expose the func itself.
    pub fn table_get(&self, instance_id: InstanceId, name: &str, index: u32) -> Result<String> {
        let inst = self.lookup_instance(instance_id).ok_or_else(|| {
            AfterburnerError::Host(format!("WebAssembly: unknown instance {instance_id}"))
        })?;
        let mut state = inst.store.lock();
        let t = inst
            .instance
            .get_table(&mut state.store, name)
            .ok_or_else(|| {
                AfterburnerError::Host(format!(
                    "WebAssembly: instance does not export table `{name}`"
                ))
            })?;
        let val = t.get(&mut state.store, index as u64).ok_or_else(|| {
            AfterburnerError::Host(format!(
                "WebAssembly.Table.get: index {index} out of bounds"
            ))
        })?;
        let (kind, is_null) = match val {
            wasmtime::Ref::Func(f) => ("funcref", f.is_none()),
            wasmtime::Ref::Extern(e) => ("externref", e.is_none()),
            _ => ("any", true),
        };
        Ok(serde_json::json!({"kind": kind, "null": is_null}).to_string())
    }

    /// Grow a table by `delta` slots, filling with null. Returns the
    /// previous size, or -1 on failure (e.g. maximum exceeded).
    pub fn table_grow(&self, instance_id: InstanceId, name: &str, delta: u32) -> Result<i64> {
        let inst = self.lookup_instance(instance_id).ok_or_else(|| {
            AfterburnerError::Host(format!("WebAssembly: unknown instance {instance_id}"))
        })?;
        let mut state = inst.store.lock();
        let t = inst
            .instance
            .get_table(&mut state.store, name)
            .ok_or_else(|| {
                AfterburnerError::Host(format!(
                    "WebAssembly: instance does not export table `{name}`"
                ))
            })?;
        // Use a null func ref as the fill value - matches the JS spec
        // default for `WebAssembly.Table.prototype.grow(delta)`.
        let init = wasmtime::Ref::Func(None);
        match t.grow(&mut state.store, delta as u64, init) {
            Ok(prev) => Ok(prev as i64),
            Err(_) => Ok(-1),
        }
    }

    // ---- Standalone Memory / Table / Global ---------------------
    //
    // These back `new WebAssembly.Memory(descriptor)` /
    // `new WebAssembly.Table(descriptor)` /
    // `new WebAssembly.Global(descriptor, value)` - resources the
    // user creates outside an Instance. Each owns a fresh `Store`
    // because wasmtime's Store-typed handles can't migrate between
    // stores; the JS wrapper holds the standalone id and routes
    // ops through these methods.

    pub fn memory_standalone_create(&self, initial: u32, maximum: Option<u32>) -> Result<u64> {
        if initial > MAX_WASM32_PAGES {
            return Err(AfterburnerError::Host(format!(
                "Memory::new: initial pages ({initial}) exceeds 32-bit maximum ({MAX_WASM32_PAGES})"
            )));
        }
        if let Some(max) = maximum {
            if max < initial {
                return Err(AfterburnerError::Host(format!(
                    "Memory::new: maximum pages ({max}) must be >= initial pages ({initial})"
                )));
            }
            if max > MAX_WASM32_PAGES {
                return Err(AfterburnerError::Host(format!(
                    "Memory::new: maximum pages ({max}) exceeds 32-bit maximum ({MAX_WASM32_PAGES})"
                )));
            }
        }
        let ty = MemoryTypeBuilder::new()
            .min(u64::from(initial))
            .max(maximum.map(u64::from))
            .build()
            .map_err(|e| AfterburnerError::Host(format!("Memory::new: {e}")))?;

        let prev = self
            .state()
            .standalone
            .memory_count
            .fetch_add(1, Ordering::AcqRel);
        if prev >= MAX_STANDALONE_RESOURCES {
            self.state()
                .standalone
                .memory_count
                .fetch_sub(1, Ordering::AcqRel);
            return Err(AfterburnerError::Host(format!(
                "Memory::new: max standalone memories ({MAX_STANDALONE_RESOURCES}) exceeded"
            )));
        }
        let mut store = self.new_sub_store();
        let memory = match wasmtime::Memory::new(&mut store, ty) {
            Ok(m) => m,
            Err(e) => {
                self.state()
                    .standalone
                    .memory_count
                    .fetch_sub(1, Ordering::AcqRel);
                return Err(classify_sub_error(e, "Memory::new"));
            }
        };
        let id = self
            .state()
            .standalone
            .next_id
            .fetch_add(1, Ordering::Relaxed);
        self.state().standalone.memories.insert(
            id,
            Arc::new(PerInstanceLock::new(StandaloneMemory { store, memory })),
        );
        Ok(id)
    }

    pub fn memory_standalone_size(&self, id: u64) -> Result<u64> {
        let cell = self
            .lookup_standalone_memory(id)
            .ok_or_else(|| AfterburnerError::Host(format!("standalone memory {id} unknown")))?;
        let state = cell.lock();
        Ok(state.memory.data(&state.store).len() as u64)
    }

    pub fn memory_standalone_grow(&self, id: u64, delta_pages: u32) -> Result<i64> {
        let cell = self
            .lookup_standalone_memory(id)
            .ok_or_else(|| AfterburnerError::Host(format!("standalone memory {id} unknown")))?;
        let mut state = cell.lock();
        // Copy out the wasmtime::Memory handle (it's Copy via
        // wasmtime's internal Stored<T> handle abstraction) so we
        // can take a mutable borrow of `state.store` for the grow call.
        // Aggregate memory accounting happens inside `AggregateLimiter`
        // under this exclusive store lock and refunds automatically on Drop.
        let mem = state.memory;
        match mem.grow(&mut state.store, u64::from(delta_pages)) {
            Ok(prev) => Ok(prev as i64),
            Err(_) => Ok(-1),
        }
    }

    pub fn memory_standalone_read(&self, id: u64, offset: u32, len: u32) -> Result<Vec<u8>> {
        let cell = self
            .lookup_standalone_memory(id)
            .ok_or_else(|| AfterburnerError::Host(format!("standalone memory {id} unknown")))?;
        let state = cell.lock();
        let data = state.memory.data(&state.store);
        let start = offset as usize;
        let end = start
            .checked_add(len as usize)
            .ok_or_else(|| AfterburnerError::Host("standalone memory read: overflow".into()))?;
        if end > data.len() {
            return Err(AfterburnerError::Host(
                "standalone memory read: out of bounds".into(),
            ));
        }
        Ok(data[start..end].to_vec())
    }

    pub fn memory_standalone_write(&self, id: u64, offset: u32, bytes: &[u8]) -> Result<()> {
        let cell = self
            .lookup_standalone_memory(id)
            .ok_or_else(|| AfterburnerError::Host(format!("standalone memory {id} unknown")))?;
        let mut state = cell.lock();
        let mem = state.memory;
        let data = mem.data_mut(&mut state.store);
        let start = offset as usize;
        let end = start
            .checked_add(bytes.len())
            .ok_or_else(|| AfterburnerError::Host("standalone memory write: overflow".into()))?;
        if end > data.len() {
            return Err(AfterburnerError::Host(
                "standalone memory write: out of bounds".into(),
            ));
        }
        data[start..end].copy_from_slice(bytes);
        Ok(())
    }

    pub fn memory_standalone_drop(&self, id: u64) {
        if let Some(cell) = self
            .state
            .get()
            .and_then(|s| s.standalone.memories.remove(&id))
        {
            cell.lock().store.data_mut().limits.release_all();
            self.state()
                .standalone
                .memory_count
                .fetch_sub(1, Ordering::AcqRel);
        }
    }

    pub fn global_standalone_create(
        &self,
        ty: &str,
        mutable: bool,
        init: WasmValue,
    ) -> Result<u64> {
        let prev = self
            .state()
            .standalone
            .global_count
            .fetch_add(1, Ordering::AcqRel);
        if prev >= MAX_STANDALONE_RESOURCES {
            self.state()
                .standalone
                .global_count
                .fetch_sub(1, Ordering::AcqRel);
            return Err(AfterburnerError::Host(format!(
                "Global::new: max standalone globals ({MAX_STANDALONE_RESOURCES}) exceeded"
            )));
        }
        let mut store = self.new_sub_store();
        let val_ty = match ty {
            "i32" => ValType::I32,
            "i64" => ValType::I64,
            "f32" => ValType::F32,
            "f64" => ValType::F64,
            other => {
                self.state()
                    .standalone
                    .global_count
                    .fetch_sub(1, Ordering::AcqRel);
                return Err(AfterburnerError::Host(format!(
                    "Global: unknown value type `{other}`"
                )));
            }
        };
        let init_val = match init.coerce(&val_ty) {
            Ok(v) => v,
            Err(e) => {
                self.state()
                    .standalone
                    .global_count
                    .fetch_sub(1, Ordering::AcqRel);
                return Err(e);
            }
        };
        let mt = if mutable {
            wasmtime::Mutability::Var
        } else {
            wasmtime::Mutability::Const
        };
        let g = match wasmtime::Global::new(
            &mut store,
            wasmtime::GlobalType::new(val_ty, mt),
            init_val,
        ) {
            Ok(g) => g,
            Err(e) => {
                self.state()
                    .standalone
                    .global_count
                    .fetch_sub(1, Ordering::AcqRel);
                return Err(AfterburnerError::Host(format!("Global::new: {e}")));
            }
        };
        let id = self
            .state()
            .standalone
            .next_id
            .fetch_add(1, Ordering::Relaxed);
        self.state().standalone.globals.insert(
            id,
            Arc::new(PerInstanceLock::new(StandaloneGlobal { store, global: g })),
        );
        Ok(id)
    }

    pub fn global_standalone_get(&self, id: u64) -> Result<WasmValue> {
        let cell = self
            .lookup_standalone_global(id)
            .ok_or_else(|| AfterburnerError::Host(format!("standalone global {id} unknown")))?;
        let mut state = cell.lock();
        let g = state.global;
        let v = g.get(&mut state.store);
        Ok(match v {
            Val::I32(x) => WasmValue::I32(x),
            Val::I64(x) => WasmValue::I64(x),
            Val::F32(x) => WasmValue::F32(f32::from_bits(x)),
            Val::F64(x) => WasmValue::F64(f64::from_bits(x)),
            _ => return Err(AfterburnerError::Host("Global: unsupported type".into())),
        })
    }

    pub fn global_standalone_set(&self, id: u64, value: WasmValue) -> Result<()> {
        let cell = self
            .lookup_standalone_global(id)
            .ok_or_else(|| AfterburnerError::Host(format!("standalone global {id} unknown")))?;
        let mut state = cell.lock();
        let g = state.global;
        let ty = g.ty(&state.store).content().clone();
        let coerced = value.coerce(&ty)?;
        g.set(&mut state.store, coerced)
            .map_err(|e| AfterburnerError::Host(format!("Global.set: {e}")))
    }

    pub fn global_standalone_drop(&self, id: u64) {
        if self
            .state
            .get()
            .and_then(|s| s.standalone.globals.remove(&id))
            .is_some()
        {
            self.state()
                .standalone
                .global_count
                .fetch_sub(1, Ordering::AcqRel);
        }
    }

    pub fn table_standalone_create(
        &self,
        elem: &str,
        initial: u32,
        maximum: Option<u32>,
    ) -> Result<u64> {
        if let Some(max) = maximum
            && max < initial
        {
            return Err(AfterburnerError::Host(format!(
                "Table::new: maximum ({max}) must be >= initial ({initial})"
            )));
        }
        let prev = self
            .state()
            .standalone
            .table_count
            .fetch_add(1, Ordering::AcqRel);
        if prev >= MAX_STANDALONE_RESOURCES {
            self.state()
                .standalone
                .table_count
                .fetch_sub(1, Ordering::AcqRel);
            return Err(AfterburnerError::Host(format!(
                "Table::new: max standalone tables ({MAX_STANDALONE_RESOURCES}) exceeded"
            )));
        }
        let mut store = self.new_sub_store();
        let ref_ty = match elem {
            "anyfunc" | "funcref" => wasmtime::RefType::FUNCREF,
            "externref" => wasmtime::RefType::EXTERNREF,
            other => {
                self.state()
                    .standalone
                    .table_count
                    .fetch_sub(1, Ordering::AcqRel);
                return Err(AfterburnerError::Host(format!(
                    "Table: unknown element type `{other}`"
                )));
            }
        };
        let init = match elem {
            "externref" => wasmtime::Ref::Extern(None),
            _ => wasmtime::Ref::Func(None),
        };
        let table_ty = match wasmtime::TableType::new(ref_ty, initial, maximum) {
            Ok(ty) => ty,
            Err(e) => {
                self.state()
                    .standalone
                    .table_count
                    .fetch_sub(1, Ordering::AcqRel);
                return Err(AfterburnerError::Host(format!("TableType::new: {e}")));
            }
        };
        let t = match wasmtime::Table::new(&mut store, table_ty, init) {
            Ok(t) => t,
            Err(e) => {
                self.state()
                    .standalone
                    .table_count
                    .fetch_sub(1, Ordering::AcqRel);
                return Err(AfterburnerError::Host(format!("Table::new: {e}")));
            }
        };
        let id = self
            .state()
            .standalone
            .next_id
            .fetch_add(1, Ordering::Relaxed);
        self.state().standalone.tables.insert(
            id,
            Arc::new(PerInstanceLock::new(StandaloneTable { store, table: t })),
        );
        Ok(id)
    }

    pub fn table_standalone_size(&self, id: u64) -> Result<u32> {
        let cell = self
            .lookup_standalone_table(id)
            .ok_or_else(|| AfterburnerError::Host(format!("standalone table {id} unknown")))?;
        let state = cell.lock();
        Ok(state.table.size(&state.store) as u32)
    }

    pub fn table_standalone_grow(&self, id: u64, delta: u32) -> Result<i64> {
        let cell = self
            .lookup_standalone_table(id)
            .ok_or_else(|| AfterburnerError::Host(format!("standalone table {id} unknown")))?;
        let mut state = cell.lock();
        let t = state.table;
        let init = wasmtime::Ref::Func(None);
        match t.grow(&mut state.store, delta as u64, init) {
            Ok(prev) => Ok(prev as i64),
            Err(_) => Ok(-1),
        }
    }

    pub fn table_standalone_drop(&self, id: u64) {
        if self
            .state
            .get()
            .and_then(|s| s.standalone.tables.remove(&id))
            .is_some()
        {
            self.state()
                .standalone
                .table_count
                .fetch_sub(1, Ordering::AcqRel);
        }
    }

    /// Instantiate a previously-compiled module with the
    /// `wasi_snapshot_preview1` import set satisfied by `afterburner-wasi-host`,
    /// then call its `_start` export. Returns `(exit_code_or_err, fuel_consumed)`.
    ///
    /// Security enforcement:
    /// * Every `preopens` entry is validated against `manifold.fs`:
    ///   `FsAccess::None` rejects all preopens; `ReadOnly` validates via
    ///   `fs_host::validate_read` and mounts with `FsPerms::ReadOnly`;
    ///   `ReadWrite` validates via `fs_host::validate_write` and mounts
    ///   with `FsPerms::ReadWrite`.
    /// * Under `manifold.is_sealed()`, stdio is wired to bounded memory pipes
    ///   (never inheriting the host process's stdin/stdout/stderr).
    /// * The sub-Store carries `StoreLimits` (`max_memory_bytes`), outer fuel,
    ///   and the outer wall-clock `deadline`.
    pub fn run_wasi(
        &self,
        module_id: ModuleId,
        config_json: &str,
        manifold: &Manifold,
        output_ceiling: usize,
        budget: ExecBudget,
    ) -> (Result<i32>, u64) {
        use afterburner_wasi_host::p2::pipe::{MemoryInputPipe, MemoryOutputPipe};
        use afterburner_wasi_host::{FsPerms, WasiCtxBuilder};

        let module = match self.lookup_module(module_id) {
            Some(m) => m,
            None => {
                return (
                    Err(AfterburnerError::Host(format!(
                        "WebAssembly: unknown module {module_id}"
                    ))),
                    0,
                );
            }
        };
        let cfg: serde_json::Value = match serde_json::from_str(config_json) {
            Ok(v) => v,
            Err(e) => {
                return (Err(AfterburnerError::Host(format!("WASI config: {e}"))), 0);
            }
        };

        let mut builder = WasiCtxBuilder::new();
        if let Some(args) = cfg.get("args").and_then(|v| v.as_array()) {
            for a in args {
                if let Some(s) = a.as_str() {
                    builder.arg(s);
                }
            }
        }
        if let Some(env) = cfg.get("env").and_then(|v| v.as_object()) {
            for (k, v) in env {
                if let Some(s) = v.as_str() {
                    builder.env(k, s);
                }
            }
        }
        if manifold.is_open() && budget.deadline.is_none() {
            builder.inherit_stdout();
            builder.inherit_stderr();
            builder.inherit_stdin();
        } else {
            builder
                .stdin(MemoryInputPipe::new(bytes::Bytes::new()))
                .stdout(MemoryOutputPipe::new(output_ceiling.min(1024 * 1024)))
                .stderr(MemoryOutputPipe::new(64 * 1024));
        }
        if let Some(preopens) = cfg.get("preopens").and_then(|v| v.as_object()) {
            for (guest, host) in preopens {
                if let Some(host_path) = host.as_str() {
                    let (resolved, perms) = match &manifold.fs {
                        FsAccess::None => {
                            return (
                                Err(AfterburnerError::PermissionDenied(
                                    "WASI preopen denied by manifold".into(),
                                )),
                                0,
                            );
                        }
                        FsAccess::ReadOnly(_) => {
                            match afterburner_node_compat::fs_host::validate_read(
                                host_path,
                                &manifold.fs,
                            ) {
                                Ok(p) => (p, FsPerms::ReadOnly),
                                Err(e) => return (Err(e), 0),
                            }
                        }
                        FsAccess::ReadWrite(_) => {
                            match afterburner_node_compat::fs_host::validate_write(
                                host_path,
                                &manifold.fs,
                            ) {
                                Ok(p) => (p, FsPerms::ReadWrite),
                                Err(e) => return (Err(e), 0),
                            }
                        }
                    };
                    if let Err(e) = builder.preopened_dir(&resolved, guest, perms) {
                        return (Err(AfterburnerError::Host(format!("WASI preopen: {e}"))), 0);
                    }
                }
            }
        }
        let wasi = builder.build_p1().deadline(budget.deadline);
        let mut store = Store::new(
            &self.engine,
            WasiSubStoreData {
                wasi,
                limits: self.new_aggregate_limiter(),
            },
        );
        store.limiter(|s| &mut s.limits);
        if let Err(e) = arm_store_budget(
            &mut store,
            self.epoch_clock.as_deref(),
            self.metered,
            budget,
        ) {
            return (Err(e), 0);
        }
        let mut linker = wasmtime::Linker::<WasiSubStoreData>::new(&self.engine);
        if let Err(e) = afterburner_wasi_host::p1::add_to_linker_sync(&mut linker, |s| &mut s.wasi)
        {
            return (
                Err(AfterburnerError::Host(format!("WASI linker: {e}"))),
                consumed_fuel(&store, budget),
            );
        }
        let instance = match linker.instantiate(&mut store, &module.module) {
            Ok(inst) => inst,
            Err(e) => {
                return (
                    Err(classify_sub_error(e, "WASI instantiate")),
                    consumed_fuel(&store, budget),
                );
            }
        };
        let start = match instance.get_typed_func::<(), ()>(&mut store, "_start") {
            Ok(f) => f,
            Err(e) => {
                return (
                    Err(AfterburnerError::Host(format!("WASI: _start missing: {e}"))),
                    consumed_fuel(&store, budget),
                );
            }
        };
        let call_res = start.call(&mut store, ());
        let used = consumed_fuel(&store, budget);
        match call_res {
            Ok(()) => (Ok(0), used),
            Err(e) => {
                if let Some(t) = find_trap(&e) {
                    match t {
                        Trap::OutOfFuel => return (Err(AfterburnerError::FuelExhausted), used),
                        Trap::Interrupt => return (Err(AfterburnerError::Timeout), used),
                        _ => {}
                    }
                }
                // wasmtime wraps the WASI exit in an anyhow chain.
                // Walk every cause AND check the outermost error.
                if let Some(exit) = e.downcast_ref::<afterburner_wasi_host::I32Exit>() {
                    return (Ok(exit.0), used);
                }
                for cause in e.chain() {
                    if let Some(exit) = cause.downcast_ref::<afterburner_wasi_host::I32Exit>() {
                        return (Ok(exit.0), used);
                    }
                }
                // Last-ditch: scan every cause's Debug + Display for
                // the I32Exit signature. Wasmtime versions vary on
                // whether the cause-chain exposes the raw error or
                // just a formatted Trap. Display shape is
                // `Exited with i32 exit status N`; Debug shape is
                // `I32Exit(N)`.
                let marker = "Exited with i32 exit status ";
                let dbg_marker = "I32Exit(";
                for cause in e.chain() {
                    let display = format!("{cause}");
                    if let Some(idx) = display.find(marker) {
                        let rest = &display[idx + marker.len()..];
                        let end = rest
                            .find(|c: char| !c.is_ascii_digit() && c != '-')
                            .unwrap_or(rest.len());
                        if let Ok(code) = rest[..end].parse::<i32>() {
                            return (Ok(code), used);
                        }
                    }
                    let debug = format!("{cause:?}");
                    if let Some(idx) = debug.find(dbg_marker) {
                        let rest = &debug[idx + dbg_marker.len()..];
                        if let Some(end) = rest.find(')')
                            && let Ok(code) = rest[..end].trim().parse::<i32>()
                        {
                            return (Ok(code), used);
                        }
                    }
                }
                // Final fallback: scan the top-level Debug - wasmtime's
                // error often inlines the cause text there.
                let outer_dbg = format!("{e:?}");
                if let Some(idx) = outer_dbg.find(marker) {
                    let rest = &outer_dbg[idx + marker.len()..];
                    let end = rest
                        .find(|c: char| !c.is_ascii_digit() && c != '-')
                        .unwrap_or(rest.len());
                    if let Ok(code) = rest[..end].parse::<i32>() {
                        return (Ok(code), used);
                    }
                }
                (Err(classify_sub_error(e, "WASI: trap")), used)
            }
        }
    }
}

/// Cross-boundary value type. Polyfill encodes JS numbers /
/// BigInts into this; the host coerces to the wasmtime [`Val`] that
/// matches the export's declared param type.
#[derive(Debug, Clone, Copy)]
pub enum WasmValue {
    I32(i32),
    I64(i64),
    F32(f32),
    F64(f64),
}

impl WasmValue {
    /// Convert into a [`wasmtime::Val`] matching the requested
    /// `ValType`. Allows JS to pass a plain number for any numeric
    /// type - we coerce here so the polyfill doesn't need to know
    /// the export's signature ahead of time.
    fn coerce(self, ty: &ValType) -> Result<Val> {
        match (self, ty) {
            (WasmValue::I32(v), ValType::I32) => Ok(Val::I32(v)),
            (WasmValue::I64(v), ValType::I64) => Ok(Val::I64(v)),
            (WasmValue::F32(v), ValType::F32) => Ok(Val::F32(v.to_bits())),
            (WasmValue::F64(v), ValType::F64) => Ok(Val::F64(v.to_bits())),
            // Cross-type coercions: JS number → any numeric type.
            (WasmValue::I32(v), ValType::I64) => Ok(Val::I64(v as i64)),
            (WasmValue::I64(v), ValType::I32) => {
                if v < i32::MIN as i64 || v > i32::MAX as i64 {
                    Err(AfterburnerError::Host(format!(
                        "WebAssembly: i64 {v} doesn't fit in i32"
                    )))
                } else {
                    Ok(Val::I32(v as i32))
                }
            }
            (WasmValue::I32(v), ValType::F32) => Ok(Val::F32((v as f32).to_bits())),
            (WasmValue::I32(v), ValType::F64) => Ok(Val::F64((v as f64).to_bits())),
            (WasmValue::I64(v), ValType::F32) => Ok(Val::F32((v as f32).to_bits())),
            (WasmValue::I64(v), ValType::F64) => Ok(Val::F64((v as f64).to_bits())),
            (WasmValue::F32(v), ValType::I32) => Ok(Val::I32(v as i32)),
            (WasmValue::F32(v), ValType::I64) => Ok(Val::I64(v as i64)),
            (WasmValue::F32(v), ValType::F64) => Ok(Val::F64((v as f64).to_bits())),
            (WasmValue::F64(v), ValType::I32) => Ok(Val::I32(v as i32)),
            (WasmValue::F64(v), ValType::I64) => Ok(Val::I64(v as i64)),
            (WasmValue::F64(v), ValType::F32) => Ok(Val::F32((v as f32).to_bits())),
            (_, other) => Err(AfterburnerError::Host(format!(
                "WebAssembly: unsupported param type {other:?}"
            ))),
        }
    }

    fn from_val(v: Val) -> Result<Self> {
        match v {
            Val::I32(x) => Ok(WasmValue::I32(x)),
            Val::I64(x) => Ok(WasmValue::I64(x)),
            Val::F32(x) => Ok(WasmValue::F32(f32::from_bits(x))),
            Val::F64(x) => Ok(WasmValue::F64(f64::from_bits(x))),
            other => Err(AfterburnerError::Host(format!(
                "WebAssembly: unsupported result type {other:?}"
            ))),
        }
    }

    /// JSON encode using a tagged-union shape: `{type, value}`.
    /// `value` is a JS number for i32/f32/f64; for i64 we use a
    /// string since JS numbers max out at 2^53.
    pub fn to_json(&self) -> serde_json::Value {
        match self {
            WasmValue::I32(v) => serde_json::json!({"type": "i32", "value": v}),
            WasmValue::I64(v) => serde_json::json!({"type": "i64", "value": v.to_string()}),
            WasmValue::F32(v) => serde_json::json!({"type": "f32", "value": v}),
            WasmValue::F64(v) => serde_json::json!({"type": "f64", "value": v}),
        }
    }

    pub fn from_json(v: &serde_json::Value) -> Result<Self> {
        let ty = v
            .get("type")
            .and_then(|x| x.as_str())
            .ok_or_else(|| AfterburnerError::Host("WasmValue: missing `type`".into()))?;
        let val = v
            .get("value")
            .ok_or_else(|| AfterburnerError::Host("WasmValue: missing `value`".into()))?;
        match ty {
            "i32" => val
                .as_i64()
                .map(|n| WasmValue::I32(n as i32))
                .ok_or_else(|| AfterburnerError::Host("WasmValue.i32: not a number".into())),
            "i64" => {
                let s = val
                    .as_str()
                    .ok_or_else(|| AfterburnerError::Host("WasmValue.i64: not a string".into()))?;
                s.parse::<i64>()
                    .map(WasmValue::I64)
                    .map_err(|e| AfterburnerError::Host(format!("WasmValue.i64 parse: {e}")))
            }
            "f32" => val
                .as_f64()
                .map(|n| WasmValue::F32(n as f32))
                .ok_or_else(|| AfterburnerError::Host("WasmValue.f32: not a number".into())),
            "f64" => val
                .as_f64()
                .map(WasmValue::F64)
                .ok_or_else(|| AfterburnerError::Host("WasmValue.f64: not a number".into())),
            other => Err(AfterburnerError::Host(format!(
                "WasmValue: unknown type `{other}`"
            ))),
        }
    }
}

// We intentionally don't use `std::sync::Mutex` (workspace rule). The
// loader's per-instance state isn't a hot path - every JS call into
// a WASM export already crosses the wasmtime↔QuickJS boundary, so
// the Mutex overhead would be lost in the noise. Still, to honor the
// rule we use a tiny lock based on `kovan_channel` (a 1-slot bounded
// channel acts as a primitive mutex: send to acquire, recv to
// release). This keeps the dependency surface clean.
mod parking_lot_proxy {
    use kovan_channel::flavors::bounded::{
        Receiver as BoundedRx, Sender as BoundedTx, channel as bounded_channel,
    };

    /// 1-slot bounded channel acting as a mutex. `lock()` blocks
    /// until a slot is free; `Drop` on the guard returns it.
    pub struct PerInstanceLock<T: 'static> {
        tx: BoundedTx<T>,
        rx: BoundedRx<T>,
    }

    pub struct LockGuard<'a, T: 'static> {
        slot: Option<T>,
        tx: &'a BoundedTx<T>,
    }

    impl<T: 'static> PerInstanceLock<T> {
        pub fn new(value: T) -> Self {
            let (tx, rx) = bounded_channel::<T>(1);
            tx.send(value);
            Self { tx, rx }
        }

        pub fn lock(&self) -> LockGuard<'_, T> {
            // Blocking recv until the slot is free.
            let value = self.rx.recv().expect("PerInstanceLock disconnected");
            LockGuard {
                slot: Some(value),
                tx: &self.tx,
            }
        }
    }

    impl<T: 'static> std::ops::Deref for LockGuard<'_, T> {
        type Target = T;
        fn deref(&self) -> &T {
            self.slot.as_ref().unwrap()
        }
    }

    impl<T: 'static> std::ops::DerefMut for LockGuard<'_, T> {
        fn deref_mut(&mut self) -> &mut T {
            self.slot.as_mut().unwrap()
        }
    }

    impl<T: 'static> Drop for LockGuard<'_, T> {
        fn drop(&mut self) {
            if let Some(v) = self.slot.take() {
                self.tx.send(v);
            }
        }
    }
}

/// Quiet the unused-import warning when `Func` ends up not needed
/// (it's imported speculatively for the future user-imports path).
#[allow(dead_code)]
fn _force_use_func(_: Func) {}

#[cfg(test)]
mod tests {
    use super::*;

    /// Compile a WAT (WebAssembly text format) snippet to bytes
    /// using the `wat` crate. Hand-encoding binary modules is
    /// error-prone; WAT keeps the test fixtures readable.
    fn compile_wat(wat: &str) -> Vec<u8> {
        wat::parse_str(wat).expect("WAT should compile")
    }

    fn add_wasm() -> Vec<u8> {
        compile_wat(
            r#"
            (module
                (func (export "add") (param i32 i32) (result i32)
                    local.get 0
                    local.get 1
                    i32.add))
            "#,
        )
    }

    fn memory_wasm() -> Vec<u8> {
        compile_wat(
            r#"
            (module
                (memory (export "memory") 1)
                (func (export "read_first") (result i32)
                    i32.const 0
                    i32.load))
            "#,
        )
    }

    #[test]
    fn compile_then_drop_module() {
        let loader = WasmLoader::new();
        let id = loader.compile(&add_wasm()).expect("compile");
        assert!(id >= 1);
        loader.drop_module(id);
    }

    #[test]
    fn invalid_wasm_bytes_error() {
        let loader = WasmLoader::new();
        let r = loader.compile(&[0xde, 0xad, 0xbe, 0xef]);
        assert!(matches!(r, Err(AfterburnerError::Host(_))));
    }

    #[test]
    fn instantiate_and_call_add() {
        let loader = WasmLoader::new();
        let mid = loader.compile(&add_wasm()).expect("compile");
        let iid = loader.instantiate(mid).expect("instantiate");
        let result = loader
            .call_export(iid, "add", vec![WasmValue::I32(7), WasmValue::I32(35)])
            .expect("call");
        assert_eq!(result.len(), 1);
        match result[0] {
            WasmValue::I32(42) => {}
            other => panic!("unexpected result: {other:?}"),
        }
    }

    #[test]
    fn missing_export_errors() {
        let loader = WasmLoader::new();
        let mid = loader.compile(&add_wasm()).expect("compile");
        let iid = loader.instantiate(mid).expect("instantiate");
        let r = loader.call_export(iid, "does_not_exist", vec![]);
        assert!(matches!(r, Err(AfterburnerError::Host(_))));
    }

    #[test]
    fn wrong_arg_count_errors() {
        let loader = WasmLoader::new();
        let mid = loader.compile(&add_wasm()).expect("compile");
        let iid = loader.instantiate(mid).expect("instantiate");
        let r = loader.call_export(iid, "add", vec![WasmValue::I32(1)]);
        assert!(matches!(r, Err(AfterburnerError::Host(_))));
    }

    #[test]
    fn module_exports_introspection() {
        let loader = WasmLoader::new();
        let mid = loader.compile(&add_wasm()).expect("compile");
        let exports = loader.module_exports(mid).expect("exports");
        assert_eq!(exports.len(), 1);
        assert_eq!(exports[0].name, "add");
        assert_eq!(exports[0].kind, "function");
        assert_eq!(exports[0].param_count, 2);
        assert_eq!(exports[0].result_count, 1);
    }

    #[test]
    fn module_imports_introspection() {
        let loader = WasmLoader::new();
        let mid = loader.compile(&add_wasm()).expect("compile");
        let imports = loader.module_imports(mid).expect("imports");
        assert!(imports.is_empty(), "add module should have no imports");
    }

    #[test]
    fn unknown_module_id_errors() {
        let loader = WasmLoader::new();
        let r = loader.instantiate(9999);
        assert!(matches!(r, Err(AfterburnerError::Host(_))));
    }

    #[test]
    fn unknown_instance_id_errors() {
        let loader = WasmLoader::new();
        let r = loader.call_export(9999, "x", vec![]);
        assert!(matches!(r, Err(AfterburnerError::Host(_))));
    }

    #[test]
    fn drop_instance_invalidates() {
        let loader = WasmLoader::new();
        let mid = loader.compile(&add_wasm()).expect("compile");
        let iid = loader.instantiate(mid).expect("instantiate");
        loader.drop_instance(iid);
        let r = loader.call_export(iid, "add", vec![WasmValue::I32(1), WasmValue::I32(2)]);
        assert!(matches!(r, Err(AfterburnerError::Host(_))));
    }

    #[test]
    fn memory_round_trip() {
        let loader = WasmLoader::new();
        let mid = loader.compile(&memory_wasm()).expect("compile");
        let iid = loader.instantiate(mid).expect("instantiate");
        // Initially zero.
        let bytes = loader.memory_read(iid, 0, 4).expect("read");
        assert_eq!(bytes, vec![0, 0, 0, 0]);
        // Write 0x2A 0x00 0x00 0x00 (little-endian 42).
        loader
            .memory_write(iid, 0, &[0x2a, 0x00, 0x00, 0x00])
            .expect("write");
        // The exported `read_first` reads the i32 we just wrote.
        let result = loader.call_export(iid, "read_first", vec![]).expect("call");
        match result[0] {
            WasmValue::I32(42) => {}
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn memory_size_is_one_page() {
        let loader = WasmLoader::new();
        let mid = loader.compile(&memory_wasm()).expect("compile");
        let iid = loader.instantiate(mid).expect("instantiate");
        let size = loader.memory_size(iid).expect("size");
        // One page = 64 KiB.
        assert_eq!(size, 64 * 1024);
    }

    #[test]
    fn memory_read_out_of_bounds_errors() {
        let loader = WasmLoader::new();
        let mid = loader.compile(&memory_wasm()).expect("compile");
        let iid = loader.instantiate(mid).expect("instantiate");
        let r = loader.memory_read(iid, 0, u32::MAX);
        assert!(matches!(r, Err(AfterburnerError::Host(_))));
    }

    #[test]
    fn memory_write_out_of_bounds_errors() {
        let loader = WasmLoader::new();
        let mid = loader.compile(&memory_wasm()).expect("compile");
        let iid = loader.instantiate(mid).expect("instantiate");
        let r = loader.memory_write(iid, 65530, &[0; 100]);
        assert!(matches!(r, Err(AfterburnerError::Host(_))));
    }

    #[test]
    fn module_with_imports_reports_them() {
        let bytes = compile_wat(r#"(module (import "env" "log" (func (param i32))))"#);
        let loader = WasmLoader::new();
        let mid = loader.compile(&bytes).expect("compile");
        let imports = loader.module_imports(mid).expect("imports");
        assert_eq!(imports.len(), 1);
        assert_eq!(imports[0].module, "env");
        assert_eq!(imports[0].name, "log");
        assert_eq!(imports[0].kind, "function");
    }

    #[test]
    fn module_with_unsatisfied_imports_fails_to_instantiate() {
        let bytes = compile_wat(r#"(module (import "env" "log" (func (param i32))))"#);
        let loader = WasmLoader::new();
        let mid = loader.compile(&bytes).expect("compile");
        let r = loader.instantiate(mid);
        assert!(matches!(r, Err(AfterburnerError::Host(_))));
    }

    #[test]
    fn coercion_i32_to_i64_widens() {
        let v = WasmValue::I32(42);
        let coerced = v.coerce(&ValType::I64).unwrap();
        assert!(matches!(coerced, Val::I64(42)));
    }

    #[test]
    fn coercion_i64_oversized_to_i32_errors() {
        let v = WasmValue::I64(i64::MAX);
        let r = v.coerce(&ValType::I32);
        assert!(matches!(r, Err(AfterburnerError::Host(_))));
    }

    #[test]
    fn json_round_trip_each_type() {
        for v in [
            WasmValue::I32(42),
            WasmValue::I64(i64::MAX),
            WasmValue::F32(1.5),
            WasmValue::F64(2.5),
        ] {
            let json = v.to_json();
            let back = WasmValue::from_json(&json).unwrap();
            // Compare by JSON repr to skirt f32/f64 equality wobble.
            assert_eq!(v.to_json(), back.to_json());
        }
    }

    #[test]
    fn standalone_memory_invalid_limits_return_err_without_panicking() {
        let loader = WasmLoader::new();
        // max < initial previously panicked inside wasmtime::MemoryType::new.
        assert!(loader.memory_standalone_create(2, Some(1)).is_err());
        // Pages beyond 32-bit WebAssembly limit (65536).
        assert!(loader.memory_standalone_create(65_537, None).is_err());
        assert!(loader.memory_standalone_create(1, Some(65_537)).is_err());
        // Table with max < initial also returns Err cleanly.
        assert!(
            loader
                .table_standalone_create("funcref", 4, Some(2))
                .is_err()
        );
    }

    #[test]
    fn aggregate_memory_cap_applies_across_multiple_instances_and_standalone() {
        // 3 pages = 192 KiB total cap across all stores on this loader.
        let loader = WasmLoader::with_max_memory(Some(3 * 65_536));
        let mid = loader.compile(&memory_wasm()).expect("compile");
        // Each instance takes 1 page; 2 instances + 1 standalone = 3 pages.
        let i1 = loader.instantiate(mid).expect("inst 1");
        let i2 = loader.instantiate(mid).expect("inst 2");
        let s1 = loader
            .memory_standalone_create(1, Some(4))
            .expect("standalone 1");
        // A 4th page (either new instance or growing standalone) must be denied.
        assert!(loader.instantiate(mid).is_err());
        assert_eq!(loader.memory_standalone_grow(s1, 1).unwrap(), -1);
        // Dropping an instance refunds its page to the shared aggregate cap.
        loader.drop_instance(i1);
        assert_eq!(loader.memory_standalone_grow(s1, 1).unwrap(), 1);
        loader.drop_instance(i2);
        loader.memory_standalone_drop(s1);
    }

    fn spin_instance(loader: &WasmLoader) -> InstanceId {
        let module = loader
            .compile(&compile_wat(
                r#"(module (func (export "spin") (loop (br 0))))"#,
            ))
            .unwrap();
        loader.instantiate(module).unwrap()
    }

    fn fuel_budget(fuel: u64) -> ExecBudget {
        ExecBudget {
            fuel: Some(fuel),
            deadline: None,
        }
    }

    #[test]
    fn metered_standalone_loader_enforces_a_fuel_budget_exactly() {
        let loader = WasmLoader::metered(None);
        let inst = spin_instance(&loader);
        // Nothing ticks the shared engine, so only fuel can stop the loop.
        let (res, used) =
            loader.call_export_with_budget(inst, "spin", vec![], fuel_budget(1_000_000));
        assert!(
            matches!(res, Err(AfterburnerError::FuelExhausted)),
            "got {res:?}"
        );
        assert!(
            (999_000..=1_000_000).contains(&used),
            "an exhausted budget is reported as spent, got {used}"
        );
    }

    #[test]
    fn unmetered_standalone_loader_rejects_a_fuel_budget() {
        let loader = WasmLoader::new();
        let module = loader.compile(&add_wasm()).unwrap();
        let inst = loader.instantiate(module).unwrap();
        let args = vec![WasmValue::I32(2), WasmValue::I32(3)];
        let (res, used) = loader.call_export_with_budget(inst, "add", args, fuel_budget(1_000_000));
        assert!(
            matches!(res, Err(AfterburnerError::Engine(_))),
            "got {res:?}"
        );
        assert_eq!(used, 0);
    }
}
