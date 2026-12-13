// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 vertexclique
// Licensed under the Business Source License 1.1.
// Change Date: 10 years after this version's release. Change License: Apache-2.0.

//! Decides how the pooling allocator resets a recycled instance slot. With the
//! dirty-page reset only the pages a call dirtied are restored and the slot
//! stays mapped; without it the first `keep_resident` bytes are copied back
//! and the rest unmapped. Invariant: the dirty-page reset is used only when a
//! self-test on this kernel, with the linked wasmtime, shows a recycled slot
//! comes back pristine: the scan is not reliable on every kernel, and where it
//! is not a recycled slot would keep the previous instance's data. The
//! self-test runs on a one-instance copy of the real engine, so it exercises
//! the same configuration.

use afterburner_core::ab_event;
use afterburner_core::log::Level;
use std::ops::Range;
use std::sync::OnceLock;
use wasmtime::{
    Enabled, Engine, Func, Instance, Memory, Module, PoolingAllocationConfig, Ref, Result, Store,
    Table,
};

/// Resident bytes kept warm per freed pool slot when the dirty-page reset is
/// off: the slot is copied back to this and the rest unmapped.
pub(crate) const LINEAR_MEMORY_KEEP_RESIDENT: usize = 1024 * 1024;

/// Resident bytes kept warm per freed table slot.
pub(crate) const TABLE_KEEP_RESIDENT: usize = 1024 * 1024;

/// Cap on dirtied bytes restored in place per slot when the dirty-page reset
/// is active; anything a call dirties beyond it is unmapped as before. 8 MiB
/// and 4 MiB measured 0.01 and 1.08 page faults per one-row JS call on a
/// prototype with a corrected scan.
pub(crate) const DIRTY_LINEAR_MEMORY_KEEP_RESIDENT: usize = 8 * 1024 * 1024;

const PROBE_IMAGE_OFFSET: usize = 65536;
const PROBE_IMAGE: &[u8] = b"afterburner";
const OS_PAGE: usize = 4096;
const WASM_PAGE: usize = 65536;
const HUGE_PAGE: usize = 2 * 1024 * 1024;
const PROBE_INITIAL_BYTES: usize = 2 * WASM_PAGE;
const PROBE_DIRTY_FROM: usize = 2 * WASM_PAGE;
const PROBE_MIN_BYTES: usize = 1024 * 1024;
const PROBE_ROUNDS: usize = 3;
const PROBE_TABLE_SETS: [u64; 2] = [0, 600];

// (module (memory (export "m") 2) (table (export "t") 1024 funcref)
//   (data (i32.const 65536) "afterburner"))
const PROBE_WASM: &[u8] = &[
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x04, 0x05, 0x01, 0x70, 0x00, 0x80, 0x08, 0x05,
    0x03, 0x01, 0x00, 0x02, 0x07, 0x09, 0x02, 0x01, 0x6d, 0x02, 0x00, 0x01, 0x74, 0x01, 0x00, 0x0b,
    0x13, 0x01, 0x00, 0x41, 0x80, 0x80, 0x04, 0x0b, 0x0b, 0x61, 0x66, 0x74, 0x65, 0x72, 0x62, 0x75,
    0x72, 0x6e, 0x65, 0x72,
];

/// How a recycled pool instance is reset, decided once per process when the
/// first engine starts. Read it with [`crate::WasmCombustor::pool_reset`] to
/// log it or export it as a metric.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PoolReset {
    /// Only the pages a call dirtied are restored and the instance memory
    /// stays mapped.
    DirtyPages,
    /// The whole instance memory is reset and unmapped beyond the first
    /// bytes, for the given reason the dirty-page reset is off.
    Full(FullResetReason),
}

/// Why the dirty-page reset is off.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum FullResetReason {
    /// This platform or kernel has no dirty-page scan (Linux 6.7 or newer is
    /// needed).
    Unsupported,
    /// The kernel has the scan, but a recycled instance kept data from the
    /// previous one in the startup self-test, so the scan cannot be trusted
    /// here.
    StaleAfterReset,
    /// The dirty-page reset could not be set up, or the startup self-test
    /// could not run; carries the error text.
    Failed(String),
}

impl std::fmt::Display for FullResetReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unsupported => f.write_str("this platform has no dirty-page scan"),
            Self::StaleAfterReset => f.write_str(
                "a recycled instance kept data from the previous one in the startup self-test",
            ),
            Self::Failed(e) => write!(f, "the dirty-page reset could not be set up: {e}"),
        }
    }
}

impl std::fmt::Display for PoolReset {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DirtyPages => {
                f.write_str("dirty-page reset: only the pages a call wrote are restored")
            }
            Self::Full(r) => write!(f, "full reset: {r}"),
        }
    }
}

/// The pure decision: the self-test runs only when the scan is available.
fn decide(available: bool, self_test: impl FnOnce() -> Result<bool>) -> PoolReset {
    if !available {
        return PoolReset::Full(FullResetReason::Unsupported);
    }
    match self_test() {
        Ok(true) => PoolReset::DirtyPages,
        Ok(false) => PoolReset::Full(FullResetReason::StaleAfterReset),
        Err(e) => PoolReset::Full(FullResetReason::Failed(e.to_string())),
    }
}

impl PoolReset {
    /// The process-wide decision. On first call it runs the self-test on the
    /// engine `build_probe_engine` returns (a one-instance engine in
    /// dirty-page mode, built like the real one) and emits one event with the
    /// outcome. `max_memory_bytes` is the engine's per-instance memory cap.
    pub(crate) fn resolve(
        build_probe_engine: impl FnOnce() -> afterburner_core::Result<Engine>,
        max_memory_bytes: usize,
    ) -> &'static Self {
        static RESOLVED: OnceLock<PoolReset> = OnceLock::new();
        RESOLVED.get_or_init(|| {
            let decided = decide(PoolingAllocationConfig::is_pagemap_scan_available(), || {
                let engine = build_probe_engine().map_err(|e| wasmtime::format_err!("{e}"))?;
                recycled_slots_are_pristine(
                    &engine,
                    max_memory_bytes,
                    Self::DirtyPages.linear_memory_keep_resident(),
                    true,
                )
            });
            match &decided {
                Self::DirtyPages => {
                    ab_event!(Level::Info, "wasm.pool.reset", "mode" => "dirty-pages");
                }
                Self::Full(reason) => {
                    let level = if matches!(reason, FullResetReason::Failed(_)) {
                        Level::Warn
                    } else {
                        Level::Info
                    };
                    ab_event!(level, "wasm.pool.reset", "mode" => "full", "reason" => reason.to_string());
                }
            }
            decided
        })
    }

    /// Whether recycled instances are reset by restoring only dirtied pages.
    pub fn dirty_pages(&self) -> bool {
        matches!(self, Self::DirtyPages)
    }

    /// Linear-memory bytes kept resident per freed instance in this mode.
    pub(crate) fn linear_memory_keep_resident(&self) -> usize {
        if self.dirty_pages() {
            DIRTY_LINEAR_MEMORY_KEEP_RESIDENT
        } else {
            LINEAR_MEMORY_KEEP_RESIDENT
        }
    }

    /// Linear plus table bytes kept resident per pool instance.
    pub(crate) fn keep_resident_per_instance(&self) -> usize {
        self.linear_memory_keep_resident() + TABLE_KEEP_RESIDENT
    }

    /// Applies the keep-resident sizes and, in dirty-page mode, the scan.
    pub(crate) fn apply(&self, pool: &mut PoolingAllocationConfig) {
        pool.linear_memory_keep_resident(self.linear_memory_keep_resident());
        pool.table_keep_resident(TABLE_KEEP_RESIDENT);
        if self.dirty_pages() {
            pool.pagemap_scan(Enabled::Yes);
        }
    }
}

/// Index of the first byte differing from the probe's expected image (zero
/// everywhere except the data segment), or `None` when memory is pristine.
fn first_stale_byte(memory: &[u8]) -> Option<usize> {
    const ZERO_PAGE: [u8; OS_PAGE] = [0; OS_PAGE];
    let image = PROBE_IMAGE_OFFSET..PROBE_IMAGE_OFFSET + PROBE_IMAGE.len();
    let want = |i: usize| {
        if image.contains(&i) {
            PROBE_IMAGE[i - PROBE_IMAGE_OFFSET]
        } else {
            0
        }
    };
    memory
        .chunks(OS_PAGE)
        .enumerate()
        .find_map(|(page, chunk)| {
            let base = page * OS_PAGE;
            // One memcmp per page keeps the startup check in the microseconds;
            // only a page that differs or holds the image is walked byte by byte.
            let outside_image = base + chunk.len() <= image.start || base >= image.end;
            if outside_image && chunk == &ZERO_PAGE[..chunk.len()] {
                return None;
            }
            chunk
                .iter()
                .enumerate()
                .find_map(|(i, &b)| (b != want(base + i)).then_some(base + i))
        })
}

/// Whether the whole memory is the probe's expected image and every table
/// element is a null funcref.
fn slot_is_pristine(store: &mut Store<()>, memory: Memory, table: Table) -> bool {
    if first_stale_byte(memory.data(&*store)).is_some() {
        return false;
    }
    (0..table.size(&*store)).all(|i| matches!(table.get(&mut *store, i), Some(Ref::Func(None))))
}

/// Writes one byte into every `step`th 4 KiB page of `range`.
fn touch_pages(data: &mut [u8], range: Range<usize>, step: usize) {
    for page in (range.start / OS_PAGE..range.end / OS_PAGE).step_by(step) {
        data[page * OS_PAGE + 17] = 0xA5;
    }
}

/// Recycles the one pool slot of `engine`, dirtying it each round through the
/// host API, and reports whether every recycled slot came back pristine.
/// Nothing runs in the guest. `expect_scan` additionally requires that the
/// dirty-page scan ran: after one dirtied page a working scan leaves about
/// that page resident, a reset that fell back to restoring the whole
/// keep-resident prefix leaves `keep_resident` bytes.
fn recycled_slots_are_pristine(
    engine: &Engine,
    max_memory_bytes: usize,
    keep_resident: usize,
    expect_scan: bool,
) -> Result<bool> {
    let probe_bytes =
        (keep_resident + 4 * 1024 * 1024).min(max_memory_bytes) / WASM_PAGE * WASM_PAGE;
    if probe_bytes < PROBE_MIN_BYTES {
        return Err(wasmtime::format_err!(
            "instance memory limit is too small for the self-test"
        ));
    }
    let grow_pages = ((probe_bytes - PROBE_INITIAL_BYTES) / WASM_PAGE) as u64;
    let module = Module::new(engine, PROBE_WASM)?;
    let open_slot = || -> Result<(Store<()>, Memory, Table)> {
        let mut store = Store::new(engine, ());
        let instance = Instance::new(&mut store, &module, &[])?;
        let memory = instance
            .get_memory(&mut store, "m")
            .ok_or_else(|| wasmtime::format_err!("probe module lacks memory export"))?;
        let table = instance
            .get_table(&mut store, "t")
            .ok_or_else(|| wasmtime::format_err!("probe module lacks table export"))?;
        memory.grow(&mut store, grow_pages)?;
        Ok((store, memory, table))
    };

    if expect_scan {
        let (mut store, memory, _) = open_slot()?;
        memory.data_mut(&mut store)[100] = 0xA5;
        drop(store);
        let resident = engine
            .pooling_allocator_metrics()
            .ok_or_else(|| wasmtime::format_err!("the engine has no pooling allocator"))?
            .unused_memory_bytes_resident();
        if resident >= keep_resident {
            return Err(wasmtime::format_err!("the dirty-page scan did not run"));
        }
    }

    let mut first_ptr = None;
    for round in 0..=PROBE_ROUNDS {
        let (mut store, memory, table) = open_slot()?;
        let ptr = memory.data_ptr(&store) as usize;
        if *first_ptr.get_or_insert(ptr) != ptr {
            return Err(wasmtime::format_err!(
                "the pool did not reuse the instance slot"
            ));
        }
        // Round 0 reads only the page the scan check dirtied: reading the rest
        // would map it before the first write.
        let pristine = if round == 0 {
            memory.data(&store)[100] == 0
        } else {
            slot_is_pristine(&mut store, memory, table)
        };
        if !pristine {
            return Ok(false);
        }
        if round == PROBE_ROUNDS {
            return Ok(true);
        }

        let func = Func::wrap(&mut store, || {});
        let data = memory.data_mut(&mut store);
        match round {
            // Written before any read of that range, so a transparent huge page can be
            // mapped by the write, which the kernel reports differently from 4 KiB pages.
            0 => {
                let huge_start = (ptr + PROBE_DIRTY_FROM).next_multiple_of(HUGE_PAGE) - ptr;
                if huge_start + HUGE_PAGE <= probe_bytes {
                    touch_pages(data, huge_start..huge_start + HUGE_PAGE, 1);
                }
                data[100] = 0xA5;
                data[PROBE_IMAGE_OFFSET + 3] = 0xA5;
                touch_pages(data, PROBE_DIRTY_FROM..probe_bytes, 3);
            }
            // More than the keep-resident budget, so the reset must unmap the tail.
            1 => touch_pages(data, PROBE_DIRTY_FROM..probe_bytes, 1),
            _ => {
                data[100] = 0xA5;
                data[PROBE_IMAGE_OFFSET + 3] = 0xA5;
                touch_pages(data, PROBE_DIRTY_FROM..probe_bytes, 16);
            }
        }
        for i in PROBE_TABLE_SETS {
            table.set(&mut store, i, Ref::Func(Some(func)))?;
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::WasmConfig;
    use crate::wasm_engine::{build_pooled_engine, pool_max_memory_size};

    const PROBE_WAT: &str = r#"(module (memory (export "m") 2) (table (export "t") 1024 funcref) (data (i32.const 65536) "afterburner"))"#;
    const FULL: PoolReset = PoolReset::Full(FullResetReason::Unsupported);

    fn pristine() -> Vec<u8> {
        let mut m = vec![0u8; 4 * 1024 * 1024];
        m[PROBE_IMAGE_OFFSET..PROBE_IMAGE_OFFSET + PROBE_IMAGE.len()].copy_from_slice(PROBE_IMAGE);
        m
    }

    fn one_instance_engine(reset: &PoolReset) -> Engine {
        build_pooled_engine(&WasmConfig::default(), 1, reset).unwrap()
    }

    #[test]
    fn probe_module_matches_its_wat() {
        assert_eq!(PROBE_WASM, wat::parse_str(PROBE_WAT).unwrap().as_slice());
    }

    #[test]
    fn first_stale_byte_flags_only_differences() {
        let mut m = pristine();
        assert_eq!(first_stale_byte(&m), None);
        m[4096] = 1;
        assert_eq!(first_stale_byte(&m), Some(4096));
        m[4096] = 0;
        m[PROBE_IMAGE_OFFSET + 2] ^= 1;
        assert_eq!(first_stale_byte(&m), Some(PROBE_IMAGE_OFFSET + 2));
        m[PROBE_IMAGE_OFFSET + 2] ^= 1;
        m[PROBE_IMAGE_OFFSET + PROBE_IMAGE.len()] = 1;
        assert_eq!(
            first_stale_byte(&m),
            Some(PROBE_IMAGE_OFFSET + PROBE_IMAGE.len())
        );
        m[PROBE_IMAGE_OFFSET + PROBE_IMAGE.len()] = 0;
        let last = m.len() - 1;
        m[last] = 1;
        assert_eq!(first_stale_byte(&m), Some(last));
    }

    #[test]
    fn display_is_plain_text() {
        let all = [
            PoolReset::DirtyPages,
            PoolReset::Full(FullResetReason::Unsupported),
            PoolReset::Full(FullResetReason::StaleAfterReset),
            PoolReset::Full(FullResetReason::Failed("boom".into())),
        ];
        for r in all {
            let t = r.to_string();
            assert!(!t.is_empty() && !t.contains('\u{2014}') && !t.contains('\u{2013}'));
        }
        assert!(
            PoolReset::Full(FullResetReason::Failed("boom".into()))
                .to_string()
                .contains("boom")
        );
    }

    #[test]
    fn decide_maps_every_outcome() {
        let unavailable = decide(false, || panic!("the self-test must not run"));
        assert_eq!(unavailable, PoolReset::Full(FullResetReason::Unsupported));
        assert_eq!(decide(true, || Ok(true)), PoolReset::DirtyPages);
        assert_eq!(
            decide(true, || Ok(false)),
            PoolReset::Full(FullResetReason::StaleAfterReset)
        );
        assert_eq!(
            decide(true, || Err(wasmtime::format_err!("boom"))),
            PoolReset::Full(FullResetReason::Failed("boom".into()))
        );
    }

    #[test]
    fn a_dirty_slot_is_not_reported_pristine() {
        let engine = one_instance_engine(&FULL);
        let module = Module::new(&engine, PROBE_WASM).unwrap();
        let mut store = Store::new(&engine, ());
        let instance = Instance::new(&mut store, &module, &[]).unwrap();
        let memory = instance.get_memory(&mut store, "m").unwrap();
        let table = instance.get_table(&mut store, "t").unwrap();
        assert!(slot_is_pristine(&mut store, memory, table));

        memory.data_mut(&mut store)[100] = 1;
        assert!(!slot_is_pristine(&mut store, memory, table));
        memory.data_mut(&mut store)[100] = 0;
        assert!(slot_is_pristine(&mut store, memory, table));

        let func = Func::wrap(&mut store, || {});
        table.set(&mut store, 7, Ref::Func(Some(func))).unwrap();
        assert!(!slot_is_pristine(&mut store, memory, table));
    }

    #[test]
    fn full_reset_recycles_pristine_slots() {
        let engine = one_instance_engine(&FULL);
        let max = pool_max_memory_size(&WasmConfig::default());
        assert!(
            recycled_slots_are_pristine(&engine, max, FULL.linear_memory_keep_resident(), false)
                .unwrap()
        );
    }

    #[test]
    fn a_reset_without_the_scan_is_told_apart() {
        let engine = one_instance_engine(&FULL);
        let max = pool_max_memory_size(&WasmConfig::default());
        let err =
            recycled_slots_are_pristine(&engine, max, FULL.linear_memory_keep_resident(), true)
                .unwrap_err();
        assert!(err.to_string().contains("did not run"), "{err}");
    }

    #[test]
    fn the_gate_agrees_with_the_self_test() {
        if !PoolingAllocationConfig::is_pagemap_scan_available() {
            return;
        }
        let cfg = WasmConfig::default();
        let max = pool_max_memory_size(&cfg);
        let engine = one_instance_engine(&PoolReset::DirtyPages);
        let outcome = recycled_slots_are_pristine(
            &engine,
            max,
            PoolReset::DirtyPages.linear_memory_keep_resident(),
            true,
        );
        let resolved =
            PoolReset::resolve(|| build_pooled_engine(&cfg, 1, &PoolReset::DirtyPages), max);
        assert_eq!(
            matches!(outcome, Ok(true)),
            *resolved == PoolReset::DirtyPages
        );
        assert_eq!(
            matches!(outcome, Ok(false)),
            *resolved == PoolReset::Full(FullResetReason::StaleAfterReset)
        );
    }

    #[test]
    fn pool_reset_mode_report() {
        let c = crate::WasmCombustor::new(WasmConfig::default()).unwrap();
        println!("pool reset mode: {}", c.pool_reset());
        assert_eq!(
            c.resident_estimate().pool_keep_resident,
            crate::wasm_engine::POOL_TOTAL_MEMORIES as usize
                * c.pool_reset().keep_resident_per_instance()
        );
    }
}
