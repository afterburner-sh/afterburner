# Changelog

All notable changes to afterburner are documented here. This project adheres to
[Semantic Versioning](https://semver.org).

## [Unreleased]

### Fixed

- `burn install --locked` installs the npm and gem versions `burn.lock` pins, verifies each
  download against the integrity the lock recorded, and links npm packages into `node_modules`.
  Before, it resolved the manifest's ranges again and linked nothing. A lock that no longer
  matches the manifest is now an error.

## [0.3.4] - 2026-12-13

### Performance

- Recycled pool instances are reset by restoring only the pages the call dirtied when a startup
  self-test shows that the kernel's dirty-page scan restores recycled instances (needs Linux 6.7
  or newer; a kernel that fails the self-test keeps the previous reset). Measured with a
  corrected scan on a development machine: 150 to 0.01 page faults and 440 us to 247 us per
  one-row JS call. `WasmCombustor::pool_reset()` reports the mode and the reason, and
  `ResidentBreakdown::pool_keep_resident` counts a cap of 9 MiB per instance instead of 2 MiB in
  that mode.

### Security

- Enforce `Manifold` capability gates and `FuelGauge` resource bounds uniformly across host
  imports, nested `WebAssembly.*` / WASI sub-runners, SharedArrayBuffer, daemon transport
  coordinators, and native shadows (`sqlite3`, `sharp`, `argon2`, `bcrypt`, `jsonwebtoken`).
- Separate `Manifold::worker` from `Manifold::child_process` so `--allow-worker` no longer
  implies `child_process.execSync`.
- Upgrade Wasmtime from `49` to `51` (`51.0.1`), picking up the upstream GHSA-pv4f-cfmc-gph7
  fuel-amplification mitigation (`enable_licm = false` under `consume_fuel(true)`). A
  `WasmCombustor` has one runtime engine; everything compiled at runtime (user `.wasm`,
  `register_precompiled`, `register_dyn`, nested modules, `EmbedderVm`, `WasmLoader`) keeps
  the Wasmtime 51 default. Only the built-in first-party QuickJS plugin is precompiled with
  `enable_licm = true` (by a short-lived compile-only engine, then loaded into the runtime
  engine), recovering Wasmtime 49 guest throughput. `engine().increment_epoch()` keeps
  bounding JS and precompiled modules.

### Changed

- `host_columnar_reply` now enforces `FuelGauge::output_bytes` (default `DEFAULT_OUTPUT_BYTES`,
  64 MiB; or any lower per-call `output_bytes` ceiling such as 16 MiB), returning
  `AfterburnerError::OutputTooLarge { limit }` when a columnar reply blob exceeds the ceiling
  (previously uncapped; raise `FuelGauge::output_bytes` if larger columnar replies are needed).
- `process.exit` in one-shot execution under `Manifold::allow_exit = false` returns a clean
  typed `AfterburnerError::PermissionDenied` (no raw wasm backtrace); under the embedded daemon
  exit policy (`set_exit_process_on_guest_exit(false)`), guest `process.exit` terminates only
  the shard cleanly regardless of `allow_exit`.
- Nested `WebAssembly.*` modules run on per-combustor engines, inheriting
  `WasmConfig::spawn_epoch_ticker`, `parallel_compilation`, and `ticker_governance` from
  `WasmCombustor`. A nested call under `FuelGauge::fuel` runs on a fuel-metered engine and is
  charged exact fuel, so it is bounded even when nothing ticks an epoch; other nested calls use
  epoch interruption only. A standalone `WasmLoader` meters fuel only when built with
  `WasmLoader::metered`, and rejects a fuel budget otherwise. An embedder that opts out of the
  ticker should call `WasmCombustor::increment_epoch()`: ticking `engine()` alone still bounds
  JS and precompiled modules, but nested `WebAssembly.*` wall-clock timeouts need
  `increment_epoch()`.
- Outbound UDP (`dgram.Socket.prototype.send` implicit `bind(0)`) is permitted under
  `NetAccess::OutboundFull` without requiring a `ListenAccess` grant; explicit non-zero port
  binds remain gated on `ListenAccess`.
- SQLite shadow query limits now report the specific limit hit (VM step limit, result row
  limit, result byte limit, or timeout); `crypto.createSign` / `createVerify` surface
  `EACCES` permission errors when `Manifold::crypto` is false; streaming hash/sign handle
  tables evict the oldest live handle only when 1024 are open, instead of permanently rejecting
  new handles or destroying a long-lived handle after 1023 others.
- **Wasmtime `49` -> `51` on-disk compile cache compatibility:** modules serialized by Wasmtime
  49 (`.cwasm` files in on-disk AOT caches, including `WasmCombustor::serialize_module` /
  `register_precompiled_deserialize` and the plugin `.cwasm` cache) are rejected by Wasmtime
  51, so embedders with an on-disk compile cache pay a one-time cold recompile on upgrade.
- nuclei 0.5.10.
- Every crate of the workspace goes to 0.3.4.

## [0.3.3] - 2026-11-17

### Fixed

- A daemon's HTTP bodies are bytes in both directions. A response written with a `Buffer` or
  `Uint8Array` was turned into a string, so every byte of 0x80 and above left as two or three
  UTF-8 bytes (256 bytes written, 512 sent), and a request body that was not valid UTF-8 reached
  the handler with U+FFFD in place of those bytes. A response now leaves as exactly the bytes
  written (a string chunk is encoded once, with the `encoding` argument as Node's `Buffer` does)
  and a request reaches `req.on('data')` as exactly the bytes the client sent, on HTTP/1, HTTP/2
  and HTTP/3. Covered by `response_of_all_256_byte_values_arrives_exact` and
  `burn_request_bytes_echo_exact`.
- A guest's timeout no longer stretches or shrinks under load. An epoch ticker that woke late
  counted wake-ups, so a 5 s timeout took about 19 s on a loaded host; the tickers now catch up to
  elapsed time (#81), and a store created while its ticker is overdue has that backlog added to
  its deadline, so a timeout fires no earlier than one period before its time and no later than
  one late wake after it. Covered by `a_store_created_while_the_ticker_is_overdue_is_not_stopped_early`
  and the `deadline_ticks` tests in `chamber`.

### Changed

- `res.write` and `res.end` take `(chunk, encoding, callback)` as Node does. A chunk that is
  neither a string nor bytes (a number, an object) is now `ERR_INVALID_ARG_TYPE`, and an encoding
  that is not known is `ERR_UNKNOWN_ENCODING`; such a chunk was sent as its string form before.
- A daemon reply whose `body_b64` is not valid base64 answers the client 502 and reports the
  error to the guest. A reply that carries only a string `body` is still accepted.
- kovan 0.2.6. A version move: the crates used here (kovan-map, kovan-channel, kovan-queue) are
  unchanged in behaviour.
- Every crate of the workspace goes to 0.3.3.

## [0.3.2] - 2026-11-10

### Changed

- nuclei 0.5.8 and kovan 0.2.5. kovan 0.2.5 fixes the memory orderings its reclamation rests on:
  with 0.2.4 a retire could free a value with nothing ordering a reader's reads of it before the
  free, a data race under Rust's memory model that x86-64's own ordering hid. nuclei 0.5.8 requires
  kovan 0.2.5, and on macOS a FIFO read to its end no longer waits for good.
- Every crate of the workspace goes to 0.3.2.

## [0.3.1] - 2026-11-09

### Changed

- nuclei 0.5.7 and kovan 0.2.4. kovan 0.2.4 ends a thread's reservation at the drop of its
  outermost guard, and nuclei 0.5.7 submits what a thread retired before it sleeps, so a thread
  that waits (a daemon worker between requests, a pooled thread) no longer holds back memory
  other threads retire.
- Every crate of the workspace goes to 0.3.1.

## [0.3.0] - 2026-11-06

Afterburner no longer uses Tokio. nuclei is the runtime.

### Breaking

An embedder no longer runs afterburner inside a Tokio runtime. The daemon types
that took a Tokio runtime handle take a nuclei runtime handle, and the optional
`tokio` dependency of the `afterburner` crate is gone.

### Changed

- The daemon's sockets, timers, signals and HTTP serving run on nuclei, and TLS
  is rustls over a nuclei stream.
- `burn daemon`, `burn worker` and the native daemon start a nuclei runtime and
  take SIGINT and SIGTERM through nuclei; the shutdown order is unchanged.
- The DNS resolver of the Node compatibility layer runs on nuclei.
- The WASI host is afterburner's own (`afterburner-wasi-host`), derived from
  wasmtime-wasi 49 (Apache-2.0 WITH LLVM-exception) and running on nuclei.

### Dependencies

Removed: tokio, tokio-rustls, axum, hyper, hyper-util, wasmtime-wasi, the
Tokio runtime features of quinn and hickory-resolver, and the httpmock test
dependency (the tests' HTTP servers are `afterburner-mock-http`, an unpublished
workspace crate on std threads), so no lockfile of the repository holds Tokio and
a test fails if one ever does. Added: nuclei 0.5.6.

## [0.2.12] - 2026-10-27

Afterburner moves to kovan 0.2.2.

### Dependencies

`kovan-map`, `kovan-channel` and `kovan-queue` 0.2.0 -> 0.2.2. Values retired by
short-lived threads are freed while long-lived readers keep running, a wait that
ends without a wakeup leaves the channel's wait list, `after()` and `tick()` run
no thread, and a map write requires `Send` keys and values on targets with
threads. Every example's lockfile resolves the same kovan as the workspace.

### Toolchain

The minimum supported Rust version is 1.99 (kovan 0.2.1 requires it), and the
pinned toolchain is 1.99.0.

## [0.2.11] - 2026-10-25

Afterburner moves to kovan 0.2.0.

### Dependencies

`kovan-map`, `kovan-channel` and `kovan-queue` 0.1.22 -> 0.2.0. A
`HopscotchMap` remove no longer retries a failed shrink at the same population.
Every example's lockfile resolves the same kovan as the workspace.

## [0.2.10] - 2026-10-16

Afterburner engines coexist with an embedder's own Wasmtime engine on macOS.

### Embedder VM

Wasmtime installs one trap handler per process, chosen by the first engine, and
panics when a later engine asks for the other mechanism. An embedder that hosts
its own Wasmtime engine with Mach ports disabled (to stay fork-safe) aborted as
soon as an Afterburner engine started. Every Afterburner engine, including the
shared `WasmLoader` engine, now starts from `wasm_engine::base_config()`, which
uses signal-based trap handling on macOS. Other platforms are unchanged.

### Compile

`burn compile` for a Rust package now always builds into the package's own
`target/` directory, so a `CARGO_TARGET_DIR` or `build.target-dir` set by the
environment or an embedding process no longer breaks finding the compiled
`.wasm`.

## [0.2.9] - 2026-10-01

Embedders can trade NaN-payload determinism for float throughput.

### Embedder VM

The deterministic engine profile canonicalizes every NaN result by default,
so float results are bit-identical across host CPUs. That costs a
compare-and-select after every float operation, which dominates float-heavy
inner loops: an f32 matrix multiply measured about twice as slow with it on.
`embedder_vm::NanMode` picks the behaviour per engine: `Canonical` (the
default, unchanged) or `Native`, which keeps whatever NaN payload the host CPU
produced. Non-NaN results and trapping behaviour are identical in both modes.
`shared_epoch_vm_with(nan)` and `deterministic_engine_with_epoch_nan(nan)`
build the engine for a mode, one shared VM per mode, under separate
compile-cache keys. Bounded one-shot `.afb` runs take it as
`AfbRunRequest::nan_mode`.

### Dependencies

kovan-map, kovan-channel and kovan-queue move to 0.1.22. Every other
dependency moves to its latest release except the RustCrypto family: wasmtime
and wasmtime-wasi 49, wasmparser and wasm-encoder 0.260, rquickjs 0.14,
javy-plugin-api 7.1, ureq 3, zip 8, toml 1, hickory-resolver 0.26, rustyline 18,
jsonwebtoken 11 and bcrypt 0.19. The RustCrypto crates (sha1, sha2, sha3, hmac,
md-5, aes, aes-gcm, cbc, ctr, aes-kw, pbkdf2, scrypt, argon2, password-hash,
p256, p384, p521, ed25519-dalek, x25519-dalek, spki, pkcs8, num-bigint-dig), rand
0.8 and getrandom 0.2 stay on their current stable line until rsa 0.10 is
released, because stable rsa 0.9 has no release on the newer digest line.
Outbound HTTP keeps its previous behaviour on ureq 3: the same timeouts, a limit
of 5 redirects, and non-2xx statuses returned to the caller.

## [0.2.8] - 2026-09-14

Daemons are no longer JavaScript-only, and embedders get a bounded, captured
way to run a single `.afb` to completion.

### Daemon guests in Rust, Go, C and C++

A compiled Rust, Go, C or C++ module used to be one-shot by construction: the
host called `_start`, it ran, it exited. A module can now stay up and serve
HTTP by exporting four `i32`-only functions: `afterburner_alloc`,
`afterburner_dealloc`, `afterburner_daemon_init` and
`afterburner_daemon_dispatch`. The host owns the socket, the accept loop and
the HTTP stack (the same `DaemonHttp` the JavaScript path uses); the guest
turns a JSON request envelope into a JSON response with a base64 body. Data
crosses as byte buffers in the guest's own linear memory, and the host frees
every buffer it read, so guest memory stays bounded over the daemon's life.

There is no manifest field and no flag: `burn run` classifies the compiled
module by its exports. None of the four keeps today's one-shot behavior
unchanged; all four with the exact signatures runs as a daemon; some but not
all is refused, naming each missing or mismatched export, instead of silently
running a broken server once. The guest asks for ports in its init response
(`{"listen":[{"port":8080}]}`); an empty list exits 0 like a script with no
`.listen()`, and `{"error":"..."}` exits 1.

Fuel is reset to 100,000,000 instructions before init and before every
request, so a long-running daemon never drains a one-time budget; a runaway
handler traps on its own call. Memory is capped for the instance's whole
lifetime, since it is the state a daemon keeps. A trap during a request is
fatal to the instance: the in-flight request gets a 500 and `burn` exits
non-zero rather than serving from a store whose invariants it can no longer
vouch for. A native daemon runs as a single instance.

Go needs 1.24 for `//go:wasmexport`; a Go package that uses the directive is
checked for it up front with a message naming the requirement, while plain Go
packages still need only 1.21. Python and Ruby are not covered: their packages
run on a bundled interpreter that user source cannot add exports to.

Known gap: ports a native daemon asks for are not yet checked against the
manifold's `listen` grant, so `--sandbox` / `--allow-listen` do not restrict
them. JavaScript daemons are gated as before.

The design and its rationale are in `docs/wasi-daemon-abi.md`.

### `run_afb_bytes`: bounded one-shot `.afb` runs for embedders

The new `afb-run` feature adds `run_afb_bytes(afb, AfbRunRequest)`, which runs
one `.afb` to completion and hands back `AfbRunOutput` (outcome, captured
stdout and stderr, fuel used). It never writes to the host's own stdout or
stderr and never calls `std::process::exit`, so a guest that exits non-zero or
traps is reported to the caller instead of taking the host down. It depends on
the lean `afterburner-afb` crate, not the CLI or the registry client.

`AfbRunRequest` carries `stdin`, `args`, a `manifold`, `fuel`, `memory_bytes`
and `timeout`. `AfbRunOutcome` names what ended the run: `Exited(code)`,
`OutOfFuel`, `OutOfMemory`, `Timeout` or `Trapped(reason)`. A trap is never
reported as an invented exit code.

The wall clock is a real preemption: wasmtime epoch interruption on one shared
engine with a single process-wide ticker thread (10 ms granularity), not a
thread per call and not a run abandoned in the background. Compiled Python now
honors `stdin`, `fuel`, `memory_bytes`, the manifold and `timeout`; the timeout
covers booting the interpreter. A bound a dispatch path cannot enforce is
refused outright, naming the language and the bound, rather than run with less
containment than requested: Python refuses a read-only `fs` grant (it could
only offer read-write), and Ruby source refuses every bound.

`supported_bounds` / `bounds_for` expose that table so an admitting host
reaches the same answer before running anything, and `startup_floor` names
what an artifact spends before its own code runs (`PYTHON_STARTUP_FLOOR`:
256 MiB and the interpreter's boot fuel), so a budget below it is caught at
admission instead of as a trap on the first call.

### Embedder VM

`WasiCommandOpts` gains `stdin` and `max_memory_bytes` (a denied
`memory.grow` is an ordinary allocation failure inside the guest, not a trap of
the store). Command guests get deterministic `random_get` and fuel
accounting, and `EmbedderVm` is now `Clone`. `reconstruct_runtime_from_afb`
moved from behind the `bin` feature into `afterburner-wasi`, so compiled
Python is reachable under `afb-run` alone.

### Website

The docs gain a Daemon API section (JavaScript daemons, and hosting daemons
in-process from Rust) and a full reference for the native daemon ABI, with
guest examples in Rust, Go, C and C++.

## [0.2.7] - 2026-08-15

An embedded-host safety fix: a guest's `process.exit()` can no longer take the
host process down with it.

### Embedded guest-exit policy

`process.exit(code)` inside a daemon shard called `std::process::exit` on the
host. That is correct for the `burn` CLI, where the guest IS the program, and
wrong for an embedder: one daemon package's failed bootstrap could terminate
the entire host process, with no error line.

`set_exit_process_on_guest_exit(false)` selects the embedded policy. Node's
semantics still hold inside the guest (after `process.exit()` no further event
runs there), but the exit now stops THAT SHARD rather than the host: captured
stdout and stderr are flushed first, the pending reply slot is cancelled so a
caller sees a failure instead of hanging, a line naming the shard and the exit
code goes to stderr, and `shards_alive()` drops. Every drain in the shard loop
(http, timers, workers, net, outbound responses, tls, dgram) now checks the
dispatch outcome, so no already-queued event is delivered to a guest that has
exited. The CLI default is unchanged.

`crates/afterburner-wasi/tests/daemon_embedded_exit.rs` pins both halves, and
is deliberately its own test binary: the policy is process-global, and under
the default policy the guest's exit would terminate the test harness itself,
which is precisely the difference being tested.

### Dependencies

`kovan-map`, `kovan-channel` and `kovan-queue` 0.1.16 -> 0.1.19.

### Website and worker

The docs now cover daemon packages: `[metadata.daemon]` autostart and starting
a daemon in-process via `DaemonHttp` / `DaemonShardPool`. The site serves
`llms.txt`, `robots.txt` (with the `Sitemap:` directive), `sitemap.xml`, a
favicon and an apple-touch icon. HTML responses carry RFC 8288 `Link` headers
pointing at `llms.txt` (`rel="describedby"`) and `/docs` (`rel="help"`), built
by a single `htmlHeaders()` function so the apex, `/docs` and the escape hatch
cannot drift apart.

## [0.2.6] - 2026-08-04

Columnar-UDF wire fixes and a ScramDB scaffold template. The three harness
bugs below each produced a real failure against a live engine.

### Variable-width columns decode to values

A `Utf8`/`Bytea`/`Jsonb` column is a 16-byte inline-or-pointer slot per row
(length at `[0..4)`, bytes inline when the length is 12 or under, otherwise a
heap offset at `[12..16)`), not a `TypedArray` of values. The columnar harness
read it as a `Uint8Array`, so a package received a number per row and
`doc[i].toLowerCase()` failed with "not a function". Slots now decode to a JS
array of strings (or `Uint8Array` for `Bytea`), so a package indexes a
variable-width column exactly like every other dtype. A heap slice that runs
past the column's heap length is rejected by name instead of read out of
bounds.

### Constant columns are read once and broadcast

A constant column carries exactly one value for the whole batch: the host
encodes a scalar argument once rather than repeating it per row. The harness
read `row_count` elements from it and handed the package `undefined` for every
scalar argument. It now reads the single element and broadcasts it across the
batch, so the package body cannot tell a constant column from a per-row one.

### Large replies are written in full

`Javy.IO.writeSync` may accept only part of the buffer it is given. A single
call silently truncated a roughly 800KB columnar reply (10k rows of 64-char
hashes) to 148KB, and the host then rejected the short blob as out of bounds.
The reply is now drained in a loop, and a stalled write fails loudly with the
byte counts instead of truncating.

### String result columns

A package returning strings could not reply at all: the result encoder knew
only `TypedArray`s. A plain `Array` is now encoded as a `Utf8` result column
(16-byte slots plus a heap, the same shape the input path reads), with the
payload encoded once up front so the layout pass knows the exact heap size
and never reallocates. The unsupported-type error now names the actual type
rather than assuming a constructor exists.

### `burn scaffold --scramdb`

A new `scramdb` entry-point template (also `--template scramdb`) writes a
columnar batch entry (one batch in, one batch out) plus the
`[[metadata.sql.function]]` block ScramDB reads to register the function on
install, so `SELECT my_function(...)` works with no manual `CREATE FUNCTION`.
The declared argument names are load-bearing: the entry body reads its inputs
by name out of `batch.columns`, and the scaffold keeps the two in sync. An
explicit `--template` still wins over the `--scramdb` shorthand, so the two
can never silently disagree. Every other template's `[metadata]` table is
untouched.

## [0.2.5] - 2026-07-21

Compile-isolation knobs for embedders that run their own thread topology
alongside `WasmCombustor`.

### Embedder-controlled compilation and background threads

`WasmConfig` gains `parallel_compilation`: `Some(false)` forces every
Cranelift compile onto the calling thread, so `WasmCombustor` never touches
the process's global `rayon` pool - useful for an embedder that runs other
CPU-bound work on that same shared pool and does not want a wasm compile
fanning out across it. `WasmConfig` also gains `spawn_epoch_ticker`:
`Some(false)` suppresses `WasmCombustor::new`'s internal
`afterburner-epoch-ticker` thread entirely, so an embedder that already runs
a scheduler of its own can drive `Engine::increment_epoch()` from there
instead (`WasmCombustor::engine()` returns the `Clone`-able handle for this).
Both default to today's behavior (`None` = unchanged) - existing callers see
no difference.

### Embedder-owned AOT cache

`WasmCombustor::serialize_module` and the new (`unsafe`)
`register_precompiled_deserialize` expose wasmtime's compiled-artifact
serialize/deserialize directly, so an embedder can own its on-disk AOT cache
for `register_precompiled` / `register_dyn` modules without afterburner
installing a `wasmtime::Cache` (and its background cache worker) on its
behalf.

### Pool sizing without environment variables

`WasmConfig::pool_total_instances` and
`WasmConfig::pool_max_linear_memory_bytes` size the pooling allocator
programmatically, matching a library embedder's own concurrency ceiling
instead of the generic 128-instance / `BURN_MAX_LINEAR_MEMORY` defaults -
mutating process environment variables from a multithreaded program is
`unsafe` as of Rust 2024, so a library embedder needs a non-environment path.

### Defense in depth

`build_engine` now sets `wasm_threads(false)` unconditionally, matching
`embedder_vm::deterministic_engine`'s posture: the `threads` proposal is
refused at compile time for every module `WasmCombustor` ever compiles.

### Thread governance

New `afterburner-core::governance` module: `ThreadGovernance { nice, affinity,
name_prefix }` plus `apply_governance` and `spawn_governed`, applied to every
thread this workspace spawns - `ThrustEngineConfig::governance` (compute
workers and the admission sweep, overriding the NUMA pin when `affinity` is
set), `AdaptiveCombustor::with_config`'s new `AdaptiveConfig::governance` (the
background compile worker), `WasmConfig::ticker_governance` (the epoch ticker,
for embedders that keep it), and node-compat's capability helper threads (the
DNS resolver's per-call worker, the sqlite3 shadow's per-connection worker) via
`afterburner_core::governance::set_helper_governance` + the
`node_compat::spawn_governed` wrapper that reads it. `nice`/`affinity` are
Linux-only (`setpriority`/`sched_setaffinity`); a governance failure (a
negative nice without `CAP_SYS_NICE`, an unsupported platform) fails loudly at
the spawning call - never silently inside a thread whose caller has already
moved on - and pool construction cleanly unwinds any already-spawned workers
before propagating. Default (`ThreadGovernance::default()`, every field
`None`) is a pure no-op: today's ungoverned threads, unchanged names,
unchanged priority.

### Pluggable memory ledger

New `afterburner-core::ledger` module: the `MemoryLedger` trait
(`reserve`/`release` over `LedgerClass::{ModuleCache, NativeRuntime,
QueuedJob}`) lets an embedder route every tier's coarse-grained resident bytes
through its own accounting. Wired as `WasmConfig::memory_ledger` (charged at
`bytecode_cache` / `sealed_cache` / `dyn_cache` insert and evict/extinguish),
`ThrustEngineConfig::memory_ledger` (charged at job enqueue, released at
execute-or-drop), and `NativeCombustor::with_ledger` (charged at per-thread
`Runtime` creation and at the per-thread compiled-entry cache insert/evict). A
denied reservation fails the triggering call loudly with the new
`AfterburnerError::LedgerDenied`. `WasmCombustor::resident_estimate()` reports
a measured `ResidentBreakdown` (plugin module, each cache's tracked total, the
pooling allocator's keep-resident floor) for truing accounting up against
reality. `None` (the default everywhere) is a pure no-op.

### Reclassifiable memory-cap trap

`FuelGauge::limiter_tripped` is an optional `Arc<AtomicBool>` sink: when set,
it flips to `true` the instant the wasm tier's `ResourceLimiter` denies a
`memory.grow` / `table.grow` request during that call, independent of whatever
trap (if any) the guest runtime's own allocator subsequently produces - an
embedder can read it after the call returns to reclassify an opaque guest trap
as a memory-cap error with confidence, rather than guessing from the trap's
text. `None` (the default) costs nothing.

## [0.2.4] - 2026-07-01

The recording release. afterburner gains three runtime capabilities for capturing
and reproducing what a program does, adds real HTTPS for Python, and stays
binary-safe from end to end.

### Python over HTTPS

Python programs make real HTTPS requests out of the box. `urllib` and `requests`
reach live endpoints with zero configuration and no custom runtime. TLS is
terminated on the host (the host validates the server certificate and encrypts
the connection), so the guest sees plaintext and needs no certificate store or
OpenSSL build.

### Effect recording and replay

afterburner records every host-mediated effect a program performs: filesystem
reads and writes, network calls, environment reads, and child processes, each
captured at the runtime boundary with its input, its output, and a content hash.
The same recording replays. On a replay run afterburner serves the recorded
result instead of performing the real effect, so the run reproduces
deterministically without touching the network or the disk. The seam works
across all eight languages.

### Structured results and session filesystems

A run can return a structured result carrying stdout, stderr, the exit code, and
the program's typed return value together, all binary-safe so images, audio, and
other non-text output survive byte for byte. A session keeps one filesystem
across multiple runs, so a multi-step workflow (create a directory, write files,
install dependencies, build) persists from one run to the next.

### Filesystem capture for the compiled languages

The WebAssembly runtime for the compiled languages (Ruby, Rust, Go, C, C++) gains
an afterburner-owned filesystem layer that records each file operation as an
effect through its own wasip1 file-descriptor table. A real Ruby program's file
reads and writes are captured end to end over binary data, with a record-and-replay
seam that reproduces a recorded read without touching the disk. Per-language
coverage for Rust, Go, and C, and the remaining filesystem surface, continue in
later releases.

### Multimodal, binary-safe throughout

Every recorded payload, structured result, and captured file carries raw bytes
and never assumes text, so binary and multimodal data (images, audio, video)
round-trips exactly.

## [0.2.3] - 2026-06-29

Outbound HTTP for the compiled languages. Programs written in Rust, Go, C, C++,
and Ruby and compiled to WebAssembly now make HTTP and HTTPS requests through the
host, the same host-mediated networking that JavaScript and Python already had.
No raw sockets are exposed to the guest.

## [0.2.2] - 2026-06-27

Windows build fix. The emscripten filesystem shim now uses cross-platform
positional file I/O (`pread`/`pwrite` that preserve the file offset on Windows
too) and a portable inode, so the runtime compiles and runs on Windows alongside
Linux and macOS.

## [0.2.1] - 2026-06-27

The polyglot release. afterburner goes from a JavaScript/TypeScript sandbox to a
single runtime that runs, compiles, and packages eight languages, each into a
self-contained WebAssembly artifact, with zero configuration.

### Languages

- **Eight languages, one runtime**: JavaScript, TypeScript, Python, Ruby, Rust,
  Go, C, and C++. Every language gets `burn run`, `burn repl --lang`,
  `burn compile`, `burn package`, and a `burn new --lang` scaffold.
- **Python, zero-config**: `burn run script.py` works out of the box and imports
  the scientific stack (numpy, pandas, polars). Network sockets and a durable
  filesystem are available to Python programs.
- **Ruby, zero-config**: `burn run script.rb` and `burn repl --lang ruby` run a
  self-contained Ruby with no setup; gem dependencies are resolved and vendored.

### Compile to WebAssembly

- **Every language compiles to a self-contained `.afb` blob**: Python and Ruby
  pack their interpreter, your source, the standard library, and dependencies
  into one content-addressed WebAssembly artifact; Rust, Go, C, and C++ compile
  natively to `wasm32-wasip1`; JavaScript and TypeScript run on the JS engine.
  The artifact runs anywhere afterburner runs, with no recompile.
- **Multi-module projects**: C/C++/Rust/Go multi-file programs compile as one
  WASI command; Python and Ruby packages resolve sibling imports.

### Dependencies

- **`burn install` for pip, gem, and npm**: one command resolves and vendors
  dependencies across all three ecosystems.
- **One lockfile**: `burn.lock` v2 records pip, gem, and npm dependencies and
  interoperates with `requirements.txt`, `Gemfile`, and `package.json`. It is
  loud when a manifest and the lock disagree.
- **Offline**: vendored wheels and gems mount at run time; no network is needed
  after the first resolve.

### Runtime and sandbox

- **Zero configuration**: no environment variables to run a program. Language
  runtimes are embedded in the binary or fetched once into `~/.burn`, and
  everything works offline thereafter.
- **Sealed by default**: a program gets no filesystem, network, or environment
  access unless granted. `--allow-fs-read`, `--allow-fs-write`, `--allow-net`,
  and `--allow-env` grant narrowly; `-A` allows all.
- **Size-agnostic memory**: the runtime sizes memory to the workload (a 4 GiB
  growable default), configurable per run.

### Scaffolding and tooling

- **`burn new` / `burn init --lang`**: per-language project templates, with the
  language recorded in the package manifest.
- **Toolchain preflight**: `burn compile` checks for the required toolchain up
  front and fails with a clear message instead of a cryptic exit.

### Website

- Rewritten as a polyglot site covering the eight languages, REPLs, multi-module
  packages, the registry, determinism, and the sandbox model.

[0.2.2]: https://github.com/afterburner-sh/afterburner/releases/tag/v0.2.2
[0.2.1]: https://github.com/afterburner-sh/afterburner/releases/tag/v0.2.1
[0.1.3]: https://github.com/afterburner-sh/afterburner/releases/tag/v0.1.3
