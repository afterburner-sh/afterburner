// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 vertexclique
// Licensed under the Business Source License 1.1.
// Change Date: 10 years after this version's release. Change License: Apache-2.0.

//! Lock-free id-to-state store shared by the streaming hash/HMAC and
//! sign/verify handle stores, so the two cannot drift apart.
//!
//! Ids are monotonic from 1 (`0` stays "invalid" for the JS glue). At most
//! [`MAX_STREAMING_HANDLES`] handles are live at once: nothing is evicted
//! below that, and an insert at the cap evicts the OLDEST live handle. A
//! cursor holding the lowest id that may still be live only moves forward
//! and skips ids already finalized, so each id is visited once and eviction
//! is amortized O(1). The map is created on the first insert, so a store
//! that never opens a handle allocates nothing.
//!
//! The cap is exact under the one-thread-per-store use the stores are built
//! for. Concurrent inserts can briefly overshoot it by the number of racing
//! inserts, and an insert racing the cursor past its own id is not evicted
//! until a later pass; neither can lose or corrupt a live handle.

use afterburner_core::AfterburnerError;
use kovan_map::HopscotchMap;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

/// Maximum live streaming handles per store.
pub(crate) const MAX_STREAMING_HANDLES: usize = 1024;

pub(crate) struct BoundedHandles<T: 'static> {
    map: OnceLock<HopscotchMap<u64, T>>,
    /// Last id handed out; the next one is `last_id + 1`.
    last_id: AtomicU64,
    live: AtomicUsize,
    /// Lowest id that may still be live. Only moves forward.
    oldest: AtomicU64,
    cap: usize,
}

impl<T: Clone + Send + 'static> Default for BoundedHandles<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: Clone + Send + 'static> BoundedHandles<T> {
    pub(crate) fn new() -> Self {
        Self::with_cap(MAX_STREAMING_HANDLES)
    }

    fn with_cap(cap: usize) -> Self {
        Self {
            map: OnceLock::new(),
            last_id: AtomicU64::new(0),
            live: AtomicUsize::new(0),
            oldest: AtomicU64::new(1),
            cap,
        }
    }

    /// Store `value` under a fresh id, evicting the oldest live handle first
    /// when `cap` handles are already live.
    pub(crate) fn insert(&self, value: T) -> u64 {
        let map = self.map.get_or_init(HopscotchMap::new);
        let id = self.last_id.fetch_add(1, Ordering::Relaxed) + 1;
        if self.live.fetch_add(1, Ordering::AcqRel) >= self.cap {
            self.evict_oldest(map, id);
        }
        map.insert(id, value);
        id
    }

    /// Advance the cursor to the first live id below `before` and drop it.
    fn evict_oldest(&self, map: &HopscotchMap<u64, T>, before: u64) {
        loop {
            let cur = self.oldest.load(Ordering::Acquire);
            if cur >= before {
                return;
            }
            if self
                .oldest
                .compare_exchange(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
                && map.remove(&cur).is_some()
            {
                self.live.fetch_sub(1, Ordering::AcqRel);
                return;
            }
        }
    }

    pub(crate) fn get(&self, id: u64) -> Option<T> {
        self.map.get()?.get(&id)
    }

    /// Write back an updated value for a handle read with [`Self::get`].
    /// Single-thread only: it does not check that the handle is still open.
    pub(crate) fn replace(&self, id: u64, value: T) {
        if let Some(map) = self.map.get() {
            map.insert(id, value);
        }
    }

    pub(crate) fn remove(&self, id: u64) -> Option<T> {
        let value = self.map.get()?.remove(&id)?;
        self.live.fetch_sub(1, Ordering::AcqRel);
        Some(value)
    }
}

/// The error for a handle that was finalized or evicted. `kind` is the
/// store's label (`hash`, `sign`).
pub(crate) fn handle_gone(kind: &str, id: u64) -> AfterburnerError {
    AfterburnerError::Host(format!(
        "{kind} handle {id} is not open; at most {MAX_STREAMING_HANDLES} streaming handles can be open at once"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn long_lived_handle_survives_many_short_ones() {
        let h = BoundedHandles::<u32>::new();
        let keeper = h.insert(7);
        for i in 0..5000 {
            let id = h.insert(i);
            assert!(h.remove(id).is_some());
        }
        assert_eq!(h.get(keeper), Some(7));
        h.replace(keeper, 8);
        assert_eq!(h.get(keeper), Some(8));
        assert_eq!(h.live.load(Ordering::Acquire), 1);
    }

    #[test]
    fn insert_at_the_cap_evicts_exactly_the_oldest() {
        let h = BoundedHandles::<u32>::new();
        let ids: Vec<u64> = (0..MAX_STREAMING_HANDLES as u32)
            .map(|i| h.insert(i))
            .collect();
        assert_eq!(h.live.load(Ordering::Acquire), MAX_STREAMING_HANDLES);
        let newest = h.insert(9999);
        assert_eq!(h.get(ids[0]), None);
        assert_eq!(h.get(ids[1]), Some(1));
        assert_eq!(h.get(newest), Some(9999));
        assert_eq!(h.live.load(Ordering::Acquire), MAX_STREAMING_HANDLES);
    }

    #[test]
    fn removal_makes_room_so_nothing_is_evicted_until_full_again() {
        let h = BoundedHandles::<u32>::new();
        let ids: Vec<u64> = (0..MAX_STREAMING_HANDLES as u32)
            .map(|i| h.insert(i))
            .collect();
        for &id in &ids[10..20] {
            assert!(h.remove(id).is_some());
        }
        assert_eq!(h.live.load(Ordering::Acquire), MAX_STREAMING_HANDLES - 10);
        for i in 0..10 {
            h.insert(i);
        }
        assert!(
            ids.iter()
                .filter(|id| !ids[10..20].contains(id))
                .all(|&id| h.get(id).is_some())
        );
        assert_eq!(h.live.load(Ordering::Acquire), MAX_STREAMING_HANDLES);
        // Full again: the next insert evicts the oldest, skipping the removed ids.
        h.insert(0);
        assert_eq!(h.get(ids[0]), None);
        assert!(h.get(ids[1]).is_some());
        assert_eq!(h.live.load(Ordering::Acquire), MAX_STREAMING_HANDLES);
    }

    #[test]
    fn eviction_skips_ids_already_removed() {
        let h = BoundedHandles::<u32>::with_cap(3);
        let a = h.insert(1);
        let b = h.insert(2);
        let c = h.insert(3);
        h.remove(a);
        h.insert(4);
        // Live was 2 of 3: no eviction, b and c survive.
        assert!(h.get(b).is_some() && h.get(c).is_some());
        h.insert(5);
        assert_eq!(h.get(b), None);
        assert!(h.get(c).is_some());
    }

    #[test]
    fn an_unused_store_allocates_no_map() {
        let h = BoundedHandles::<u32>::new();
        assert_eq!(h.get(1), None);
        assert_eq!(h.remove(1), None);
        h.replace(1, 0);
        assert!(h.map.get().is_none());
        h.insert(1);
        assert!(h.map.get().is_some());
    }
}
