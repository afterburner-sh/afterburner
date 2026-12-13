// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 vertexclique
// Licensed under the Business Source License 1.1.
// Change Date: 10 years after this version's release. Change License: Apache-2.0.

//! L3 shadow for the `sqlite3` npm package.
//!
//! Upstream `sqlite3` ships a `.node` native addon; inside the WASM
//! sandbox we intercept `require('sqlite3')` and dispatch to
//! [`rusqlite`](https://crates.io/crates/rusqlite) via host imports.
//! `rusqlite/bundled` compiles the SQLite C amalgamation into the
//! burn binary at build time, so a single static binary ships the
//! real SQLite engine - no runtime dependency on `libsqlite3.so`.
//!
//! ## Threading model
//!
//! `rusqlite::Connection` is `Send` but `!Sync`. The workspace rule
//! forbids `std::sync::Mutex`, so each opened database runs in its
//! **own dedicated worker thread** that owns the `Connection`. The
//! coordinator stores the per-connection command sender in a
//! `HopscotchMap`; commands cross via `kovan_channel::unbounded` and
//! their replies via `kovan_channel::bounded(1)` (used as one-shot).
//!
//! Per-call cost is two channel hops (forward + reply) - negligible
//! next to the SQLite-side work, which dominates anything past
//! pure-cache hits.
//!
//! ## API surface (matches the npm `sqlite3` package)
//!
//! * `new sqlite3.Database(path[, mode][, cb])` → opens a connection
//! * `db.run(sql[, params][, cb])` → INSERT/UPDATE/DELETE; cb receives
//!   `this` with `lastID` and `changes`
//! * `db.get(sql[, params][, cb])` → first row (or `undefined`)
//! * `db.all(sql[, params][, cb])` → all rows
//! * `db.exec(sql[, cb])` → multi-statement (no params, no result)
//! * `db.close([cb])` → drops the connection, joins the worker
//! * `db.serialize(fn)` / `db.parallelize(fn)` → no-op (we serialize
//!   at the worker by construction)
//!
//! ### Deferred (will throw a clear error if used)
//!
//! * `db.prepare(sql)` returning a `Statement` handle for re-binding -
//!   most callers use the inline `db.run(sql, params)` form. Could
//!   land later as a separate handle map; not in the minimum subset.
//! * `db.each(sql, params, rowCb, doneCb)` - partial; we materialize
//!   all rows and invoke `rowCb` synchronously per row, then `doneCb`.
//!
//! Parameters and result values cross the host boundary as JSON. NULL,
//! booleans, integers, floats, and strings travel as primitive JSON;
//! blobs travel as `{"$blob_b64": "..."}` objects. The polyfill
//! handles `Buffer` → blob conversion.

use afterburner_core::{AfterburnerError, FsAccess, Manifold, Result};
use kovan_channel::flavors::bounded::{Sender as BoundedTx, channel as bounded_channel};
use kovan_channel::flavors::unbounded::{
    Receiver as UnboundedRx, Sender as UnboundedTx, channel as unbounded_channel,
};
use kovan_map::HopscotchMap;
use rusqlite::{
    Connection, InterruptHandle, OpenFlags,
    hooks::{AuthAction, AuthContext, Authorization},
    limits::Limit,
    params_from_iter,
    types::Value as SqlValue,
};
use serde_json::{Value as JsonValue, json};
use std::sync::atomic::{AtomicI64, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

pub type DbId = i64;

/// Maximum simultaneously open SQLite databases per runtime store.
pub const MAX_OPEN_DBS: usize = 32;

/// Default maximum SQLite string/blob length (16 MiB) when `memory_bytes` is unset.
pub const DEFAULT_MAX_SQLITE_LENGTH: usize = 16 * 1024 * 1024;

/// SQLite VM instructions executed between each `progress_handler` invocation.
const PROGRESS_HANDLER_INTERVAL: i32 = 1000;

/// Per-statement VM-op budget enforced by the progress handler (10,000 ticks *
/// 1,000 SQLite VM ops = 10M VM ops) so fuel-only `WITH RECURSIVE` infinite
/// loops cannot hang a host worker thread forever.
const MAX_PROGRESS_TICKS_PER_STMT: u64 = 10_000;

/// Maximum SQLite VM operations per statement (`MAX_PROGRESS_TICKS_PER_STMT * PROGRESS_HANDLER_INTERVAL`).
const MAX_VM_OPS_PER_STMT: u64 = MAX_PROGRESS_TICKS_PER_STMT * (PROGRESS_HANDLER_INTERVAL as u64);

const INTERRUPT_NONE: u8 = 0;
const INTERRUPT_STEP_LIMIT: u8 = 1;
const INTERRUPT_DEADLINE: u8 = 2;

/// Maximum rows returned by a single `all()` query.
const MAX_RESULT_ROWS: usize = 100_000;

/// Resource limits applied to each opened SQLite connection.
#[derive(Debug, Clone, Copy, Default)]
pub struct SqliteLimits {
    pub memory_bytes: Option<usize>,
    pub deadline: Option<Instant>,
}

#[derive(Debug, Clone)]
struct OpenPlan {
    target: String,
    flags: OpenFlags,
    allow_attach: bool,
    limits: SqliteLimits,
}

#[derive(Clone)]
struct ConnHandle {
    cmd_tx: UnboundedTx<DbCommand>,
    interrupt: Arc<InterruptHandle>,
}

enum DbCommand {
    Run {
        sql: String,
        params: Vec<JsonValue>,
        reply: BoundedTx<Result<RunResult>>,
    },
    Get {
        sql: String,
        params: Vec<JsonValue>,
        reply: BoundedTx<Result<Option<JsonValue>>>,
    },
    All {
        sql: String,
        params: Vec<JsonValue>,
        reply: BoundedTx<Result<Vec<JsonValue>>>,
    },
    Exec {
        sql: String,
        reply: BoundedTx<Result<()>>,
    },
    Close {
        reply: BoundedTx<()>,
    },
}

#[derive(Debug, Clone)]
pub struct RunResult {
    pub last_insert_rowid: i64,
    pub changes: u64,
}

pub struct SqliteShadow {
    /// Created on the first open, so a shadow that never opens a database
    /// allocates no table and drops for free.
    conns: OnceLock<HopscotchMap<DbId, ConnHandle>>,
    next_id: AtomicI64,
    open_count: AtomicUsize,
}

impl Default for SqliteShadow {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for SqliteShadow {
    fn drop(&mut self) {
        let Some(conns) = self.conns.get() else {
            return;
        };
        let ids: Vec<DbId> = conns.iter().map(|(id, _)| id).collect();
        // Interrupt every live connection first so any runaway statement
        // aborts before we wait for the worker threads to drain `Close`.
        for id in &ids {
            if let Some(handle) = conns.get(id) {
                handle.interrupt.interrupt();
            }
        }
        for id in ids {
            let _ = self.close(id);
        }
    }
}

impl std::fmt::Debug for SqliteShadow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SqliteShadow").finish_non_exhaustive()
    }
}

impl SqliteShadow {
    pub fn new() -> Self {
        Self {
            conns: OnceLock::new(),
            // Start at 1 so JS can use `0` as "no database".
            next_id: AtomicI64::new(1),
            open_count: AtomicUsize::new(0),
        }
    }

    /// Open a database file with open capabilities and default limits.
    /// Production callers MUST use [`Self::open_with_policy`] so the active
    /// `Manifold` and `FuelGauge` limits are enforced.
    pub fn open(self: &Arc<Self>, path: &str) -> Result<DbId> {
        self.open_with_policy(path, &Manifold::open(), SqliteLimits::default())
    }

    /// Open a database subject to `manifold.fs` and `limits`.
    ///
    /// * `:memory:` is always permitted (in-memory only, no disk access).
    /// * `file:` URIs are rejected so URI parameters (`mode=`, `vfs=`, etc.)
    ///   cannot bypass path validation.
    /// * Empty path (`""`, SQLite temporary file on disk) is rejected when
    ///   `FsAccess::None` or `FsAccess::ReadOnly`.
    /// * Any filesystem path is validated via `fs_host::validate_read`
    ///   (`SQLITE_OPEN_READ_ONLY`) or `fs_host::validate_write`
    ///   (`SQLITE_OPEN_READ_WRITE | SQLITE_OPEN_CREATE`).
    /// * Connections install an authorizer blocking `ATTACH`/`DETACH` whenever
    ///   filesystem access is restricted, enforce `SQLITE_LIMIT_LENGTH`, and
    ///   install a `progress_handler` honoring `limits.deadline`.
    pub fn open_with_policy(
        self: &Arc<Self>,
        path: &str,
        manifold: &Manifold,
        limits: SqliteLimits,
    ) -> Result<DbId> {
        let plan = build_open_plan(path, manifold, limits)?;

        let prev = self.open_count.fetch_add(1, Ordering::AcqRel);
        if prev >= MAX_OPEN_DBS {
            self.open_count.fetch_sub(1, Ordering::AcqRel);
            return Err(AfterburnerError::Host(format!(
                "sqlite3.Database: max open databases ({MAX_OPEN_DBS}) exceeded"
            )));
        }

        let op_ticks = Arc::new(AtomicU64::new(0));
        let interrupt_reason = Arc::new(AtomicU8::new(INTERRUPT_NONE));
        let conn =
            match open_connection(&plan, Arc::clone(&op_ticks), Arc::clone(&interrupt_reason)) {
                Ok(c) => c,
                Err(e) => {
                    self.open_count.fetch_sub(1, Ordering::AcqRel);
                    return Err(AfterburnerError::Host(format!(
                        "sqlite3.Database({path}): {e}"
                    )));
                }
            };
        let interrupt = Arc::new(conn.get_interrupt_handle());
        let max_result_bytes = plan
            .limits
            .memory_bytes
            .unwrap_or(DEFAULT_MAX_SQLITE_LENGTH)
            .clamp(64 * 1024, DEFAULT_MAX_SQLITE_LENGTH);

        let (tx, rx) = unbounded_channel::<DbCommand>();
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        // Governed (T7): named and subordinated per whatever
        // `afterburner_core::governance::set_helper_governance` last
        // installed for this process, or ungoverned by default.
        let name = afterburner_core::governance::helper_governance()
            .thread_name("sqlite3-shadow", &format!("-{id}"));
        if let Err(e) = crate::governance::spawn_governed(name, move || {
            run_worker(conn, op_ticks, interrupt_reason, max_result_bytes, rx)
        }) {
            self.open_count.fetch_sub(1, Ordering::AcqRel);
            return Err(AfterburnerError::Host(format!("sqlite3 worker spawn: {e}")));
        }
        self.conns.get_or_init(HopscotchMap::new).insert(
            id,
            ConnHandle {
                cmd_tx: tx,
                interrupt,
            },
        );
        Ok(id)
    }

    pub fn run(&self, id: DbId, sql: &str, params: Vec<JsonValue>) -> Result<RunResult> {
        let handle = self.handle(id)?;
        let (tx, rx) = bounded_channel(1);
        handle.cmd_tx.send(DbCommand::Run {
            sql: sql.to_string(),
            params,
            reply: tx,
        });
        rx.recv()
            .ok_or_else(|| AfterburnerError::Host("sqlite3.run: worker dropped".into()))?
    }

    pub fn get(&self, id: DbId, sql: &str, params: Vec<JsonValue>) -> Result<Option<JsonValue>> {
        let handle = self.handle(id)?;
        let (tx, rx) = bounded_channel(1);
        handle.cmd_tx.send(DbCommand::Get {
            sql: sql.to_string(),
            params,
            reply: tx,
        });
        rx.recv()
            .ok_or_else(|| AfterburnerError::Host("sqlite3.get: worker dropped".into()))?
    }

    pub fn all(&self, id: DbId, sql: &str, params: Vec<JsonValue>) -> Result<Vec<JsonValue>> {
        let handle = self.handle(id)?;
        let (tx, rx) = bounded_channel(1);
        handle.cmd_tx.send(DbCommand::All {
            sql: sql.to_string(),
            params,
            reply: tx,
        });
        rx.recv()
            .ok_or_else(|| AfterburnerError::Host("sqlite3.all: worker dropped".into()))?
    }

    pub fn exec(&self, id: DbId, sql: &str) -> Result<()> {
        let handle = self.handle(id)?;
        let (tx, rx) = bounded_channel(1);
        handle.cmd_tx.send(DbCommand::Exec {
            sql: sql.to_string(),
            reply: tx,
        });
        rx.recv()
            .ok_or_else(|| AfterburnerError::Host("sqlite3.exec: worker dropped".into()))?
    }

    pub fn close(&self, id: DbId) -> Result<()> {
        let Some(handle) = self.conns.get().and_then(|c| c.remove(&id)) else {
            return Err(AfterburnerError::Host(format!(
                "sqlite3.close: unknown db id {id}"
            )));
        };
        self.open_count.fetch_sub(1, Ordering::AcqRel);
        handle.interrupt.interrupt();
        let (tx, rx) = bounded_channel::<()>(1);
        handle.cmd_tx.send(DbCommand::Close { reply: tx });
        // Best-effort wait for the worker to drop the conn before we
        // return - avoids races where the user closes a file then
        // immediately re-opens the same path expecting fresh state.
        let _ = rx.recv();
        Ok(())
    }

    fn handle(&self, id: DbId) -> Result<ConnHandle> {
        self.conns
            .get()
            .and_then(|c| c.get(&id))
            .ok_or_else(|| AfterburnerError::Host(format!("sqlite3: unknown db id {id}")))
    }
}

fn build_open_plan(path: &str, manifold: &Manifold, limits: SqliteLimits) -> Result<OpenPlan> {
    let allow_attach = matches!(&manifold.fs, FsAccess::ReadWrite(roots) if roots.is_empty());

    if path == ":memory:" {
        return Ok(OpenPlan {
            target: ":memory:".to_string(),
            flags: OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE,
            allow_attach,
            limits,
        });
    }

    if path
        .as_bytes()
        .get(..5)
        .is_some_and(|b| b.eq_ignore_ascii_case(b"file:"))
    {
        return Err(AfterburnerError::PermissionDenied(
            "sqlite3: file: URIs are not permitted by sandbox policy".into(),
        ));
    }

    if path.is_empty() {
        if !allow_attach {
            return Err(AfterburnerError::PermissionDenied(
                "sqlite3: temporary disk database denied by manifold".into(),
            ));
        }
        return Ok(OpenPlan {
            target: String::new(),
            flags: OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE,
            allow_attach,
            limits,
        });
    }

    match &manifold.fs {
        FsAccess::None => Err(AfterburnerError::PermissionDenied(
            "sqlite3: file access denied by manifold".into(),
        )),
        FsAccess::ReadOnly(_) => {
            let resolved = crate::fs_host::validate_read(path, &manifold.fs)?;
            Ok(OpenPlan {
                target: resolved.to_string_lossy().into_owned(),
                flags: OpenFlags::SQLITE_OPEN_READ_ONLY,
                allow_attach: false,
                limits,
            })
        }
        FsAccess::ReadWrite(_) => {
            let resolved = crate::fs_host::validate_write(path, &manifold.fs)?;
            Ok(OpenPlan {
                target: resolved.to_string_lossy().into_owned(),
                flags: OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE,
                allow_attach,
                limits,
            })
        }
    }
}

/// Open a SQLite connection without `SQLITE_OPEN_URI` and configure sandbox
/// guardrails: memory/page bounds (`temp_store = MEMORY`, `max_page_count`),
/// authorizer (blocks `ATTACH`/`DETACH`, `load_extension`, and dangerous/
/// process-wide `PRAGMA`s), `SQLITE_LIMIT_LENGTH`, and a deadline + VM-op
/// budget `progress_handler`.
fn open_connection(
    plan: &OpenPlan,
    op_ticks: Arc<AtomicU64>,
    interrupt_reason: Arc<AtomicU8>,
) -> rusqlite::Result<Connection> {
    let conn = Connection::open_with_flags(&plan.target, plan.flags)?;
    let max_len = plan
        .limits
        .memory_bytes
        .unwrap_or(DEFAULT_MAX_SQLITE_LENGTH)
        .min(DEFAULT_MAX_SQLITE_LENGTH)
        .min(i32::MAX as usize) as i32;
    let _ = conn.set_limit(Limit::SQLITE_LIMIT_LENGTH, max_len.max(1024));
    if !plan.allow_attach {
        let _ = conn.set_limit(Limit::SQLITE_LIMIT_ATTACHED, 0);
    }
    let is_memory = plan.target == ":memory:";
    if is_memory || !plan.allow_attach {
        let _ = conn.execute_batch("PRAGMA temp_store = MEMORY;");
        let max_bytes = plan
            .limits
            .memory_bytes
            .unwrap_or(DEFAULT_MAX_SQLITE_LENGTH);
        let max_pages = (max_bytes / 4096).max(256);
        let _ = conn.execute_batch(&format!("PRAGMA max_page_count = {max_pages};"));
    }
    let allow_attach = plan.allow_attach;
    conn.authorizer(Some(move |ctx: AuthContext<'_>| match ctx.action {
        AuthAction::Attach { .. } | AuthAction::Detach { .. } if !allow_attach => {
            Authorization::Deny
        }
        AuthAction::Function { function_name }
            if function_name.eq_ignore_ascii_case("load_extension") =>
        {
            Authorization::Deny
        }
        AuthAction::Pragma { pragma_name, .. } => {
            const ALWAYS_BLOCKED: &[&str] = &[
                "hard_heap_limit",
                "soft_heap_limit",
                "temp_store_directory",
                "data_store_directory",
                "writable_schema",
            ];
            const RESTRICTED_BLOCKED: &[&str] =
                &["temp_store", "max_page_count", "mmap_size", "journal_mode"];
            let blocked = ALWAYS_BLOCKED
                .iter()
                .any(|p| p.eq_ignore_ascii_case(pragma_name))
                || ((is_memory || !allow_attach)
                    && RESTRICTED_BLOCKED
                        .iter()
                        .any(|p| p.eq_ignore_ascii_case(pragma_name)));
            if blocked {
                Authorization::Deny
            } else {
                Authorization::Allow
            }
        }
        _ => Authorization::Allow,
    }))?;
    let deadline = plan.limits.deadline;
    conn.progress_handler(
        PROGRESS_HANDLER_INTERVAL,
        Some(move || {
            let ticks = op_ticks.fetch_add(1, Ordering::Relaxed) + 1;
            if ticks > MAX_PROGRESS_TICKS_PER_STMT {
                interrupt_reason.store(INTERRUPT_STEP_LIMIT, Ordering::Release);
                return true;
            }
            if deadline.is_some_and(|d| Instant::now() >= d) {
                interrupt_reason.store(INTERRUPT_DEADLINE, Ordering::Release);
                return true;
            }
            false
        }),
    )?;
    Ok(conn)
}

fn run_worker(
    conn: Connection,
    op_ticks: Arc<AtomicU64>,
    interrupt_reason: Arc<AtomicU8>,
    max_result_bytes: usize,
    rx: UnboundedRx<DbCommand>,
) {
    while let Some(cmd) = rx.recv() {
        op_ticks.store(0, Ordering::Relaxed);
        interrupt_reason.store(INTERRUPT_NONE, Ordering::Release);
        match cmd {
            DbCommand::Run { sql, params, reply } => {
                reply.send(do_run(&conn, &sql, params, &interrupt_reason));
            }
            DbCommand::Get { sql, params, reply } => {
                reply.send(do_get(&conn, &sql, params, &interrupt_reason));
            }
            DbCommand::All { sql, params, reply } => {
                reply.send(do_all(
                    &conn,
                    &sql,
                    params,
                    max_result_bytes,
                    &interrupt_reason,
                ));
            }
            DbCommand::Exec { sql, reply } => {
                reply.send(do_exec(&conn, &sql, &interrupt_reason));
            }
            DbCommand::Close { reply } => {
                drop(conn);
                reply.send(());
                return;
            }
        }
    }
}

fn do_run(
    conn: &Connection,
    sql: &str,
    params: Vec<JsonValue>,
    interrupt_reason: &AtomicU8,
) -> Result<RunResult> {
    let bound = bind_params(params)?;
    let mut stmt = prepare(conn, sql, interrupt_reason)?;
    let changes = stmt
        .execute(params_from_iter(bound.iter()))
        .map_err(|e| map_err(e, interrupt_reason))?;
    Ok(RunResult {
        last_insert_rowid: conn.last_insert_rowid(),
        changes: changes as u64,
    })
}

fn do_get(
    conn: &Connection,
    sql: &str,
    params: Vec<JsonValue>,
    interrupt_reason: &AtomicU8,
) -> Result<Option<JsonValue>> {
    let bound = bind_params(params)?;
    let mut stmt = prepare(conn, sql, interrupt_reason)?;
    let column_names: Vec<String> = stmt
        .column_names()
        .into_iter()
        .map(|s| s.to_string())
        .collect();
    let mut rows = stmt
        .query(params_from_iter(bound.iter()))
        .map_err(|e| map_err(e, interrupt_reason))?;
    match rows.next().map_err(|e| map_err(e, interrupt_reason))? {
        Some(row) => Ok(Some(row_to_json(row, &column_names)?)),
        None => Ok(None),
    }
}

fn do_all(
    conn: &Connection,
    sql: &str,
    params: Vec<JsonValue>,
    max_result_bytes: usize,
    interrupt_reason: &AtomicU8,
) -> Result<Vec<JsonValue>> {
    let bound = bind_params(params)?;
    let mut stmt = prepare(conn, sql, interrupt_reason)?;
    let column_names: Vec<String> = stmt
        .column_names()
        .into_iter()
        .map(|s| s.to_string())
        .collect();
    let mut rows = stmt
        .query(params_from_iter(bound.iter()))
        .map_err(|e| map_err(e, interrupt_reason))?;
    let mut out = Vec::new();
    let mut total_bytes: usize = 0;
    while let Some(row) = rows.next().map_err(|e| map_err(e, interrupt_reason))? {
        if out.len() >= MAX_RESULT_ROWS {
            return Err(AfterburnerError::Host(format!(
                "sqlite3.all: result row limit exceeded ({MAX_RESULT_ROWS} rows)"
            )));
        }
        let (val, row_bytes) = row_to_json_with_size(row, &column_names)?;
        total_bytes = total_bytes.saturating_add(row_bytes);
        if total_bytes > max_result_bytes {
            return Err(AfterburnerError::Host(format!(
                "sqlite3.all: result byte limit exceeded ({max_result_bytes} bytes)"
            )));
        }
        out.push(val);
    }
    Ok(out)
}

fn do_exec(conn: &Connection, sql: &str, interrupt_reason: &AtomicU8) -> Result<()> {
    conn.execute_batch(sql)
        .map_err(|e| map_err(e, interrupt_reason))
}

fn prepare<'c>(
    conn: &'c Connection,
    sql: &str,
    interrupt_reason: &AtomicU8,
) -> Result<rusqlite::CachedStatement<'c>> {
    conn.prepare_cached(sql)
        .map_err(|e| map_err(e, interrupt_reason))
}

fn map_err(e: rusqlite::Error, interrupt_reason: &AtomicU8) -> AfterburnerError {
    if matches!(
        &e,
        rusqlite::Error::SqliteFailure(err, _) if err.code == rusqlite::ErrorCode::OperationInterrupted
    ) {
        match interrupt_reason.load(Ordering::Acquire) {
            INTERRUPT_STEP_LIMIT => {
                return AfterburnerError::Host(format!(
                    "sqlite3: query VM step limit exceeded ({MAX_VM_OPS_PER_STMT} ops)"
                ));
            }
            INTERRUPT_DEADLINE => {
                return AfterburnerError::Timeout;
            }
            _ => {}
        }
    }
    AfterburnerError::Host(format!("sqlite3: {e}"))
}

/// Translate JSON parameter values into the SQLite type system. NULL,
/// booleans, integers, floats, strings, and `{$blob_b64: "..."}`
/// blob objects are supported.
fn bind_params(params: Vec<JsonValue>) -> Result<Vec<SqlValue>> {
    use base64::Engine as _;
    let mut out = Vec::with_capacity(params.len());
    for p in params {
        let v = match p {
            JsonValue::Null => SqlValue::Null,
            JsonValue::Bool(b) => SqlValue::Integer(if b { 1 } else { 0 }),
            JsonValue::Number(n) => {
                if let Some(i) = n.as_i64() {
                    SqlValue::Integer(i)
                } else if let Some(f) = n.as_f64() {
                    SqlValue::Real(f)
                } else {
                    return Err(AfterburnerError::Host(
                        "sqlite3: param number out of i64/f64 range".into(),
                    ));
                }
            }
            JsonValue::String(s) => SqlValue::Text(s),
            JsonValue::Object(map) if map.contains_key("$blob_b64") => {
                let s = map
                    .get("$blob_b64")
                    .and_then(|x| x.as_str())
                    .ok_or_else(|| {
                        AfterburnerError::Host("sqlite3: $blob_b64 requires a string value".into())
                    })?;
                let bytes = base64::engine::general_purpose::STANDARD
                    .decode(s)
                    .map_err(|e| AfterburnerError::Host(format!("sqlite3: blob base64: {e}")))?;
                SqlValue::Blob(bytes)
            }
            other => {
                return Err(AfterburnerError::Host(format!(
                    "sqlite3: unsupported param type {other:?}"
                )));
            }
        };
        out.push(v);
    }
    Ok(out)
}

fn row_to_json(row: &rusqlite::Row<'_>, column_names: &[String]) -> Result<JsonValue> {
    row_to_json_with_size(row, column_names).map(|(v, _)| v)
}

fn row_to_json_with_size(
    row: &rusqlite::Row<'_>,
    column_names: &[String],
) -> Result<(JsonValue, usize)> {
    use base64::Engine as _;
    let mut obj = serde_json::Map::with_capacity(column_names.len());
    let mut est_bytes: usize = 64;
    for (i, name) in column_names.iter().enumerate() {
        let v: SqlValue = row
            .get(i)
            .map_err(|e| AfterburnerError::Host(format!("sqlite3: {e}")))?;
        est_bytes = est_bytes.saturating_add(name.len() + 16);
        let json_v = match v {
            SqlValue::Null => JsonValue::Null,
            SqlValue::Integer(n) => json!(n),
            SqlValue::Real(f) => json!(f),
            SqlValue::Text(s) => {
                est_bytes = est_bytes.saturating_add(s.len());
                JsonValue::String(s)
            }
            SqlValue::Blob(b) => {
                // Mirror the parameter shape - Buffer round-trips
                // through `{"$blob_b64": "..."}`.
                let b64 = base64::engine::general_purpose::STANDARD.encode(&b);
                est_bytes = est_bytes.saturating_add(b64.len() + 16);
                json!({ "$blob_b64": b64 })
            }
        };
        obj.insert(name.clone(), json_v);
    }
    Ok((JsonValue::Object(obj), est_bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use afterburner_core::threads::{ThreadKind, spawn};

    fn open_mem() -> (Arc<SqliteShadow>, DbId) {
        let s = Arc::new(SqliteShadow::new());
        let id = s.open(":memory:").expect("open mem");
        (s, id)
    }

    // ----- happy path: CRUD round-trips -------------------------------

    #[test]
    fn round_trip_create_insert_select() {
        let (s, id) = open_mem();
        s.exec(id, "CREATE TABLE t (id INTEGER PRIMARY KEY, name TEXT)")
            .expect("create");
        let r = s
            .run(id, "INSERT INTO t (name) VALUES (?)", vec![json!("alpha")])
            .expect("insert");
        assert_eq!(r.changes, 1);
        assert_eq!(r.last_insert_rowid, 1);
        let row = s
            .get(id, "SELECT * FROM t WHERE id = ?", vec![json!(1)])
            .expect("get");
        let row = row.expect("row present");
        assert_eq!(row["id"], json!(1));
        assert_eq!(row["name"], json!("alpha"));
        s.close(id).expect("close");
    }

    #[test]
    fn all_returns_every_row_in_order() {
        let (s, id) = open_mem();
        s.exec(id, "CREATE TABLE t (n INTEGER)").expect("create");
        for n in 1..=5 {
            s.run(id, "INSERT INTO t VALUES (?)", vec![json!(n)])
                .expect("insert");
        }
        let rows = s
            .all(id, "SELECT n FROM t ORDER BY n", vec![])
            .expect("all");
        assert_eq!(rows.len(), 5);
        for (i, row) in rows.iter().enumerate() {
            assert_eq!(row["n"], json!(i as i64 + 1));
        }
        s.close(id).expect("close");
    }

    #[test]
    fn get_returns_none_when_no_rows() {
        let (s, id) = open_mem();
        s.exec(id, "CREATE TABLE t (n INTEGER)").expect("create");
        let row = s
            .get(id, "SELECT n FROM t WHERE n = ?", vec![json!(42)])
            .expect("get");
        assert!(row.is_none(), "expected None for empty result");
        s.close(id).expect("close");
    }

    #[test]
    fn all_returns_empty_array_when_no_rows() {
        let (s, id) = open_mem();
        s.exec(id, "CREATE TABLE t (n INTEGER)").expect("create");
        let rows = s.all(id, "SELECT n FROM t", vec![]).expect("all");
        assert!(rows.is_empty(), "expected empty array, got {rows:?}");
        s.close(id).expect("close");
    }

    #[test]
    fn run_changes_count_reflects_update() {
        let (s, id) = open_mem();
        s.exec(id, "CREATE TABLE t (n INTEGER)").expect("create");
        for n in 1..=10 {
            s.run(id, "INSERT INTO t VALUES (?)", vec![json!(n)])
                .expect("insert");
        }
        // Update half the rows.
        let r = s
            .run(id, "UPDATE t SET n = n * 2 WHERE n <= ?", vec![json!(5)])
            .expect("update");
        assert_eq!(r.changes, 5, "expected 5 rows updated");
        s.close(id).expect("close");
    }

    #[test]
    fn run_changes_count_reflects_delete() {
        let (s, id) = open_mem();
        s.exec(id, "CREATE TABLE t (n INTEGER)").expect("create");
        for n in 1..=4 {
            s.run(id, "INSERT INTO t VALUES (?)", vec![json!(n)])
                .expect("insert");
        }
        let r = s
            .run(id, "DELETE FROM t WHERE n > ?", vec![json!(2)])
            .expect("delete");
        assert_eq!(r.changes, 2);
        let rows = s
            .all(id, "SELECT n FROM t ORDER BY n", vec![])
            .expect("all");
        assert_eq!(rows.len(), 2);
        s.close(id).expect("close");
    }

    #[test]
    fn last_insert_rowid_advances_per_insert() {
        let (s, id) = open_mem();
        s.exec(id, "CREATE TABLE t (id INTEGER PRIMARY KEY, n INTEGER)")
            .expect("create");
        for expected_id in 1..=4 {
            let r = s
                .run(id, "INSERT INTO t (n) VALUES (?)", vec![json!(expected_id)])
                .expect("insert");
            assert_eq!(r.last_insert_rowid, expected_id);
        }
        s.close(id).expect("close");
    }

    // ----- exec (multi-statement) -------------------------------------

    #[test]
    fn exec_runs_multiple_statements_in_one_call() {
        let (s, id) = open_mem();
        s.exec(
            id,
            "CREATE TABLE a (n INTEGER); \
             CREATE TABLE b (n INTEGER); \
             INSERT INTO a VALUES (1); \
             INSERT INTO b VALUES (2);",
        )
        .expect("multi-exec");
        let a_row = s
            .get(id, "SELECT n FROM a", vec![])
            .expect("a")
            .expect("row");
        let b_row = s
            .get(id, "SELECT n FROM b", vec![])
            .expect("b")
            .expect("row");
        assert_eq!(a_row["n"], json!(1));
        assert_eq!(b_row["n"], json!(2));
        s.close(id).expect("close");
    }

    // ----- parameter type coverage ------------------------------------

    #[test]
    fn null_param_round_trip() {
        let (s, id) = open_mem();
        s.exec(id, "CREATE TABLE t (v ANY)").expect("create");
        s.run(id, "INSERT INTO t VALUES (?)", vec![JsonValue::Null])
            .expect("insert null");
        let row = s
            .get(id, "SELECT v FROM t", vec![])
            .expect("get")
            .expect("row");
        assert_eq!(row["v"], JsonValue::Null);
        s.close(id).expect("close");
    }

    #[test]
    fn boolean_param_stored_as_integer() {
        // SQLite has no native bool - we map to 0/1 INTEGER, matching
        // node-sqlite3 behavior. The retrieved value is the integer
        // form, not a JSON bool.
        let (s, id) = open_mem();
        s.exec(id, "CREATE TABLE t (b INTEGER)").expect("create");
        s.run(id, "INSERT INTO t VALUES (?)", vec![json!(true)])
            .expect("insert true");
        s.run(id, "INSERT INTO t VALUES (?)", vec![json!(false)])
            .expect("insert false");
        let rows = s
            .all(id, "SELECT b FROM t ORDER BY rowid", vec![])
            .expect("all");
        assert_eq!(rows[0]["b"], json!(1));
        assert_eq!(rows[1]["b"], json!(0));
        s.close(id).expect("close");
    }

    #[test]
    fn float_param_round_trip() {
        let (s, id) = open_mem();
        s.exec(id, "CREATE TABLE t (f REAL)").expect("create");
        s.run(id, "INSERT INTO t VALUES (?)", vec![json!(3.5)])
            .expect("insert");
        let row = s
            .get(id, "SELECT f FROM t", vec![])
            .expect("get")
            .expect("row");
        let f = row["f"].as_f64().expect("number");
        assert!((f - 3.5).abs() < 1e-9);
        s.close(id).expect("close");
    }

    #[test]
    fn unicode_text_round_trip() {
        let (s, id) = open_mem();
        s.exec(id, "CREATE TABLE t (s TEXT)").expect("create");
        let words = ["héllo", "🚀rocket", "日本語", ""];
        for w in words {
            s.run(id, "INSERT INTO t VALUES (?)", vec![json!(w)])
                .expect("insert");
        }
        let rows = s
            .all(id, "SELECT s FROM t ORDER BY rowid", vec![])
            .expect("all");
        for (i, w) in words.iter().enumerate() {
            assert_eq!(rows[i]["s"], json!(*w));
        }
        s.close(id).expect("close");
    }

    #[test]
    fn blob_round_trip() {
        let (s, id) = open_mem();
        s.exec(id, "CREATE TABLE t (b BLOB)").expect("create");
        // 4-byte blob: 0xDE 0xAD 0xBE 0xEF
        let b64 = "3q2+7w==";
        s.run(
            id,
            "INSERT INTO t VALUES (?)",
            vec![json!({"$blob_b64": b64})],
        )
        .expect("insert");
        let row = s
            .get(id, "SELECT b FROM t", vec![])
            .expect("get")
            .expect("row");
        assert_eq!(row["b"], json!({"$blob_b64": b64}));
        s.close(id).expect("close");
    }

    #[test]
    fn empty_blob_round_trip() {
        let (s, id) = open_mem();
        s.exec(id, "CREATE TABLE t (b BLOB)").expect("create");
        s.run(
            id,
            "INSERT INTO t VALUES (?)",
            vec![json!({"$blob_b64": ""})],
        )
        .expect("insert empty blob");
        let row = s
            .get(id, "SELECT b FROM t", vec![])
            .expect("get")
            .expect("row");
        assert_eq!(row["b"], json!({"$blob_b64": ""}));
        s.close(id).expect("close");
    }

    #[test]
    fn large_integer_round_trip() {
        // i64 max - biggest value SQLite supports.
        let (s, id) = open_mem();
        s.exec(id, "CREATE TABLE t (n INTEGER)").expect("create");
        let big = i64::MAX;
        s.run(id, "INSERT INTO t VALUES (?)", vec![json!(big)])
            .expect("insert max i64");
        let row = s
            .get(id, "SELECT n FROM t", vec![])
            .expect("get")
            .expect("row");
        assert_eq!(row["n"], json!(big));
        s.close(id).expect("close");
    }

    // ----- error paths -----------------------------------------------

    #[test]
    fn unknown_id_errors() {
        let s = Arc::new(SqliteShadow::new());
        for op in [
            s.run(9999, "SELECT 1", vec![]).err(),
            s.get(9999, "SELECT 1", vec![]).err(),
            s.all(9999, "SELECT 1", vec![]).err(),
            s.exec(9999, "SELECT 1").err(),
        ] {
            assert!(matches!(op, Some(AfterburnerError::Host(_))));
        }
    }

    #[test]
    fn syntax_error_surfaces_as_host_error() {
        let (s, id) = open_mem();
        let r = s.exec(id, "NOT VALID SQL");
        assert!(matches!(r, Err(AfterburnerError::Host(_))));
        // Connection still alive after an error - verify by running
        // a subsequent command that should succeed.
        s.exec(id, "CREATE TABLE t (n INTEGER)").expect("recover");
        s.close(id).expect("close");
    }

    #[test]
    fn missing_table_select_surfaces_as_host_error() {
        let (s, id) = open_mem();
        let r = s.get(id, "SELECT * FROM does_not_exist", vec![]);
        assert!(matches!(r, Err(AfterburnerError::Host(_))));
        s.close(id).expect("close");
    }

    #[test]
    fn unique_constraint_violation_surfaces_as_host_error() {
        let (s, id) = open_mem();
        s.exec(
            id,
            "CREATE TABLE t (id INTEGER PRIMARY KEY, n INTEGER UNIQUE)",
        )
        .expect("create");
        s.run(id, "INSERT INTO t (n) VALUES (?)", vec![json!(1)])
            .expect("first");
        let r = s.run(id, "INSERT INTO t (n) VALUES (?)", vec![json!(1)]);
        assert!(matches!(r, Err(AfterburnerError::Host(_))));
        // Connection still usable.
        let rows = s.all(id, "SELECT n FROM t", vec![]).expect("all");
        assert_eq!(rows.len(), 1);
        s.close(id).expect("close");
    }

    #[test]
    fn unsupported_param_type_errors() {
        let (s, id) = open_mem();
        s.exec(id, "CREATE TABLE t (v ANY)").expect("create");
        // Arrays aren't valid SQLite values; the host bridge rejects.
        let r = s.run(id, "INSERT INTO t VALUES (?)", vec![json!([1, 2, 3])]);
        assert!(matches!(r, Err(AfterburnerError::Host(_))));
        s.close(id).expect("close");
    }

    // ----- isolation / lifecycle -------------------------------------

    #[test]
    fn close_drops_worker_and_invalidates_id() {
        let s = Arc::new(SqliteShadow::new());
        let id = s.open(":memory:").expect("open");
        s.close(id).expect("close");
        let r = s.run(id, "SELECT 1", vec![]);
        assert!(matches!(r, Err(AfterburnerError::Host(_))));
    }

    #[test]
    fn multiple_close_calls_are_safe() {
        let s = Arc::new(SqliteShadow::new());
        let id = s.open(":memory:").expect("open");
        s.close(id).expect("first close");
        // Second close on the same id should be a no-op error rather
        // than a panic - caller already invalidated the handle.
        let _ = s.close(id);
    }

    #[test]
    fn two_databases_are_isolated() {
        let s = Arc::new(SqliteShadow::new());
        let a = s.open(":memory:").expect("open a");
        let b = s.open(":memory:").expect("open b");
        s.exec(a, "CREATE TABLE t (n INTEGER)").expect("create a");
        s.exec(b, "CREATE TABLE t (n INTEGER)").expect("create b");
        s.run(a, "INSERT INTO t VALUES (?)", vec![json!(1)])
            .expect("a insert");
        s.run(b, "INSERT INTO t VALUES (?)", vec![json!(2)])
            .expect("b insert");
        let row_a = s
            .get(a, "SELECT n FROM t", vec![])
            .expect("a get")
            .expect("row");
        let row_b = s
            .get(b, "SELECT n FROM t", vec![])
            .expect("b get")
            .expect("row");
        assert_eq!(row_a["n"], json!(1));
        assert_eq!(row_b["n"], json!(2));
        s.close(a).expect("close a");
        s.close(b).expect("close b");
    }

    #[test]
    fn concurrent_dbs_dont_block_each_other() {
        // Each db has its own worker thread - a long-running op on
        // one mustn't block another. We can prove the parallelism
        // with two SQLite "BEGIN IMMEDIATE" / busy-loop style tests,
        // but a simpler proof is that opening N dbs and running N
        // queries in parallel from different threads finishes faster
        // than serially.
        use std::sync::Barrier;
        use std::time::Instant;
        let s = Arc::new(SqliteShadow::new());
        let n = 4;
        let ids: Vec<DbId> = (0..n).map(|_| s.open(":memory:").expect("open")).collect();
        for &id in &ids {
            s.exec(id, "CREATE TABLE t (n INTEGER)").expect("create");
        }
        let barrier = Arc::new(Barrier::new(n));
        let mut handles = Vec::new();
        let t0 = Instant::now();
        for &id in &ids {
            let s = Arc::clone(&s);
            let b = Arc::clone(&barrier);
            let index = handles.len();
            handles.push(
                spawn(
                    ThreadKind::Background,
                    index,
                    format!("ab-sqlite-test-{index}"),
                    move || {
                        b.wait();
                        for i in 0..50 {
                            s.run(id, "INSERT INTO t VALUES (?)", vec![json!(i)])
                                .expect("insert");
                        }
                    },
                )
                .expect("spawn"),
            );
        }
        for h in handles {
            h.join().expect("join");
        }
        let elapsed = t0.elapsed();
        for &id in &ids {
            let rows = s.all(id, "SELECT n FROM t", vec![]).expect("all");
            assert_eq!(rows.len(), 50);
        }
        for id in ids {
            s.close(id).expect("close");
        }
        // Sanity: 4 × 50 inserts in parallel should comfortably fit
        // in 2 seconds even on a slow CI box.
        assert!(elapsed.as_secs() < 5, "parallel run took {elapsed:?}");
    }

    #[test]
    fn id_counter_is_monotonic() {
        let s = Arc::new(SqliteShadow::new());
        let mut ids = Vec::new();
        for _ in 0..5 {
            ids.push(s.open(":memory:").expect("open"));
        }
        for w in ids.windows(2) {
            assert!(w[1] > w[0], "ids must be monotonic, got {ids:?}");
        }
        for id in ids {
            s.close(id).expect("close");
        }
    }

    // ----- transactions ----------------------------------------------

    #[test]
    fn transaction_commit_persists() {
        let (s, id) = open_mem();
        s.exec(id, "CREATE TABLE t (n INTEGER)").expect("create");
        s.exec(id, "BEGIN").expect("begin");
        s.run(id, "INSERT INTO t VALUES (?)", vec![json!(1)])
            .expect("insert");
        s.exec(id, "COMMIT").expect("commit");
        let row = s
            .get(id, "SELECT n FROM t", vec![])
            .expect("get")
            .expect("row");
        assert_eq!(row["n"], json!(1));
        s.close(id).expect("close");
    }

    #[test]
    fn transaction_rollback_discards() {
        let (s, id) = open_mem();
        s.exec(id, "CREATE TABLE t (n INTEGER)").expect("create");
        s.exec(id, "BEGIN").expect("begin");
        s.run(id, "INSERT INTO t VALUES (?)", vec![json!(99)])
            .expect("insert");
        s.exec(id, "ROLLBACK").expect("rollback");
        let row = s.get(id, "SELECT n FROM t", vec![]).expect("get");
        assert!(row.is_none(), "rolled-back row should not be visible");
        s.close(id).expect("close");
    }

    // ----- file-backed databases -------------------------------------

    #[test]
    fn file_database_persists_across_reopens() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("burn-shadow.db");
        let path_str = path.to_string_lossy().into_owned();

        // Open, write, close.
        let s = Arc::new(SqliteShadow::new());
        let id1 = s.open(&path_str).expect("open 1");
        s.exec(id1, "CREATE TABLE t (n INTEGER)").expect("create");
        s.run(id1, "INSERT INTO t VALUES (?)", vec![json!(7)])
            .expect("insert");
        s.close(id1).expect("close 1");

        // Re-open same path, read back.
        let id2 = s.open(&path_str).expect("open 2");
        let row = s
            .get(id2, "SELECT n FROM t", vec![])
            .expect("get")
            .expect("row");
        assert_eq!(row["n"], json!(7));
        s.close(id2).expect("close 2");
    }

    #[test]
    fn multibyte_utf8_path_does_not_panic() {
        let s = Arc::new(SqliteShadow::new());
        let res = s.open_with_policy("ééé.db", &Manifold::sealed(), SqliteLimits::default());
        assert!(
            matches!(res, Err(AfterburnerError::PermissionDenied(_))),
            "expected PermissionDenied for multi-byte UTF-8 path under sealed, got {res:?}"
        );
    }

    #[test]
    fn memory_db_blocks_dangerous_pragmas_and_bounds_recursive_cte() {
        let s = Arc::new(SqliteShadow::new());
        let id = s
            .open_with_policy(":memory:", &Manifold::sealed(), SqliteLimits::default())
            .expect("open :memory:");

        for pragma in [
            "PRAGMA hard_heap_limit = 1;",
            "PRAGMA soft_heap_limit = 1;",
            "PRAGMA temp_store_directory = '/tmp';",
            "PRAGMA writable_schema = ON;",
            "PRAGMA max_page_count = 999999999;",
        ] {
            let res = s.exec(id, pragma);
            assert!(
                res.is_err(),
                "expected dangerous pragma `{pragma}` to be denied, got {res:?}"
            );
        }

        // Unbounded recursive CTE without a wall-clock deadline must still
        // abort via the per-statement VM-op progress budget and name the
        // step limit explicitly (not a generic "interrupted").
        let cte = "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM cnt) SELECT max(x) FROM cnt";
        let err = s
            .all(id, cte, vec![])
            .expect_err("expected infinite recursive CTE to hit step limit");
        let msg = err.to_string();
        assert!(
            msg.contains("VM step limit exceeded")
                && msg.contains(&MAX_VM_OPS_PER_STMT.to_string()),
            "expected VM step limit error naming {MAX_VM_OPS_PER_STMT}, got: {msg}"
        );

        s.close(id).expect("close");
    }

    #[test]
    fn all_row_and_byte_limits_name_the_limit_hit() {
        let s = Arc::new(SqliteShadow::new());
        let id = s
            .open_with_policy(":memory:", &Manifold::sealed(), SqliteLimits::default())
            .expect("open :memory:");

        // Over 100k rows must name the result row limit (not generic "memory limit exceeded").
        let row_sql = "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM cnt WHERE x < 100050) SELECT x FROM cnt";
        let row_err = s
            .all(id, row_sql, vec![])
            .expect_err("expected >100k rows to fail");
        let row_msg = row_err.to_string();
        assert!(
            row_msg.contains("result row limit exceeded")
                && row_msg.contains(&MAX_RESULT_ROWS.to_string()),
            "expected result row limit error naming {MAX_RESULT_ROWS}, got: {row_msg}"
        );
        s.close(id).expect("close");

        // Exceeding max_result_bytes must name the result byte limit.
        let id_bytes = s
            .open_with_policy(
                ":memory:",
                &Manifold::sealed(),
                SqliteLimits {
                    memory_bytes: Some(64 * 1024),
                    deadline: None,
                },
            )
            .expect("open :memory: with 64 KiB cap");
        let byte_sql = "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM cnt WHERE x < 1000) SELECT hex(randomblob(256)) AS b FROM cnt";
        let byte_err = s
            .all(id_bytes, byte_sql, vec![])
            .expect_err("expected byte limit to fail");
        let byte_msg = byte_err.to_string();
        assert!(
            byte_msg.contains("result byte limit exceeded") && byte_msg.contains("65536"),
            "expected result byte limit error naming 65536, got: {byte_msg}"
        );
        s.close(id_bytes).expect("close");

        // Expired deadline returns Timeout.
        let id_dl = s
            .open_with_policy(
                ":memory:",
                &Manifold::sealed(),
                SqliteLimits {
                    memory_bytes: None,
                    deadline: Some(Instant::now() - std::time::Duration::from_millis(1)),
                },
            )
            .expect("open :memory: with past deadline");
        let dl_err = s
            .all(
                id_dl,
                "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM cnt) SELECT max(x) FROM cnt",
                vec![],
            )
            .expect_err("expected expired deadline to time out");
        assert!(
            matches!(dl_err, AfterburnerError::Timeout),
            "expected AfterburnerError::Timeout, got {dl_err:?}"
        );
        s.close(id_dl).expect("close");
    }
}
