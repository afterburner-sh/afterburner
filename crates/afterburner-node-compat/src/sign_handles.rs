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

use crate::bounded_handles::{BoundedHandles, handle_gone};
use crate::crypto_host::DigestState;
use afterburner_core::Result;

/// Live handles are capped (see `bounded_handles`): opening one
/// past the cap evicts the oldest live handle, so a daemon that abandons
/// handles stays bounded without ever bricking `createSign` / `createVerify`.
#[derive(Default)]
pub struct SignHandleStore {
    handles: BoundedHandles<DigestState>,
}

impl SignHandleStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn open(&self, algorithm: &str) -> Result<u64> {
        let state = DigestState::new(algorithm)?;
        Ok(self.handles.insert(state))
    }

    pub fn update(&self, handle: u64, data: &[u8]) -> Result<()> {
        let mut state = self
            .handles
            .get(handle)
            .ok_or_else(|| handle_gone("sign", handle))?;
        state.update(data);
        self.handles.replace(handle, state);
        Ok(())
    }

    /// Remove the handle and return the owned `DigestState` for
    /// one-shot finalization. Subsequent calls on the same handle
    /// fail with a clear message.
    pub fn take(&self, handle: u64) -> Result<DigestState> {
        self.handles
            .remove(handle)
            .ok_or_else(|| handle_gone("sign", handle))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::bounded_handles::MAX_STREAMING_HANDLES;

    #[test]
    fn abandoned_sign_handles_evict_oldest_without_bricking() {
        let store = SignHandleStore::new();
        let ids: Vec<u64> = (0..MAX_STREAMING_HANDLES + 32)
            .map(|_| store.open("RS256").expect("open"))
            .collect();
        for &evicted_id in &ids[..32] {
            assert!(store.take(evicted_id).is_err());
        }
        let latest = *ids.last().unwrap();
        store.update(latest, b"payload").expect("update latest");
        assert!(store.take(latest).is_ok());
    }

    #[test]
    fn long_lived_handle_survives_two_thousand_others() {
        let store = SignHandleStore::new();
        let keeper = store.open("RS256").expect("open keeper");
        for _ in 0..2000 {
            let id = store.open("RS256").expect("open");
            store.take(id).expect("take");
        }
        store.update(keeper, b"payload").expect("keeper still open");
        assert!(store.take(keeper).is_ok());
    }
}
