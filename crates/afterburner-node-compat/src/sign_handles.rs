// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 vertexclique
// Licensed under the Business Source License 1.1.
// Change Date: 10 years after this version's release. Change License: Apache-2.0.

//! Per-runtime handle store for streaming `crypto.createSign` /
//! `createVerify`. The JS API expects to keep a cursor alive across
//! `.update(chunk)` calls; each cursor maps to a [`DigestState`] kept
//! in a lock-free `HopscotchMap` keyed by an `AtomicU64`-allocated id.
//!
//! Because scripts are synchronous within a thrust and `DigestState`
//! is `Clone`, the update path "clone out, feed the chunk, insert
//! back" is race-free inside one thrust. Two concurrent thrusts each
//! hold their own [`SignHandleStore`] - one per `HostState` in the
//! WASM path, one per thread-local on the native path.

use crate::crypto_host::DigestState;
use afterburner_core::{AfterburnerError, Result};
use kovan_map::HopscotchMap;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

/// Maximum live streaming sign/verify handles per runtime store. When
/// exceeded by abandoned handles in a long-running daemon, the oldest slot
/// in the FIFO ring is evicted in O(1) so `createSign` / `createVerify`
/// stay bounded in memory without ever bricking.
const MAX_SIGN_HANDLES: usize = 1024;

#[derive(Default)]
pub struct SignHandleStore {
    states: HopscotchMap<u64, DigestState>,
    next_id: AtomicU64,
    ring: OnceLock<Box<[AtomicU64]>>,
}

impl SignHandleStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn open(&self, algorithm: &str) -> Result<u64> {
        let state = DigestState::new(algorithm)?;
        // Start ids at 1 so `0` is reserved as "invalid" - the JS glue
        // can check the return value cheaply.
        let id = self.next_id.fetch_add(1, Ordering::Relaxed) + 1;
        let ring = self
            .ring
            .get_or_init(|| (0..MAX_SIGN_HANDLES).map(|_| AtomicU64::new(0)).collect());
        let slot = ((id - 1) as usize) % MAX_SIGN_HANDLES;
        let evicted = ring[slot].swap(id, Ordering::AcqRel);
        if evicted != 0 {
            let _ = self.states.remove(&evicted);
        }
        self.states.insert(id, state);
        Ok(id)
    }

    pub fn update(&self, handle: u64, data: &[u8]) -> Result<()> {
        let mut state = self
            .states
            .get(&handle)
            .ok_or_else(|| AfterburnerError::Host(format!("sign handle {handle} not found")))?;
        state.update(data);
        self.states.insert(handle, state);
        Ok(())
    }

    /// Remove the handle and return the owned `DigestState` for
    /// one-shot finalization. Subsequent calls on the same handle
    /// fail with a clear message.
    pub fn take(&self, handle: u64) -> Result<DigestState> {
        self.states
            .remove(&handle)
            .ok_or_else(|| AfterburnerError::Host(format!("sign handle {handle} not found")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn abandoned_sign_handles_evict_oldest_without_bricking() {
        let store = SignHandleStore::new();
        let mut ids = Vec::new();
        for _ in 0..(MAX_SIGN_HANDLES + 32) {
            let id = store.open("RS256").expect("open must succeed");
            ids.push(id);
        }
        for &evicted_id in &ids[..32] {
            assert!(
                store.take(evicted_id).is_err(),
                "expected handle {evicted_id} to have been evicted"
            );
        }
        let latest = *ids.last().unwrap();
        store.update(latest, b"payload").expect("update latest");
        assert!(store.take(latest).is_ok());
    }
}
