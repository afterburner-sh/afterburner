// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 vertexclique
// Licensed under the Business Source License 1.1.
// Change Date: 10 years after this version's release. Change License: Apache-2.0.

//! Per-runtime handle store for streaming `crypto.createHash` /
//! `createHmac`. Same `Clone`-on-update, lock-free-map pattern as
//! [`crate::sign_handles::SignHandleStore`], but with two handle kinds
//! (plain digest vs keyed HMAC) sharing one id space.
//!
//! Separate from `SignHandleStore` because the semantics differ -
//! `finalize_digest` doesn't take a key, while sign's finalize does -
//! and keeping them split makes each type's API obvious at the call
//! site without a chain of `match` arms.

use crate::crypto_host::{DigestState, HmacState};
use afterburner_core::{AfterburnerError, Result};
use kovan_map::HopscotchMap;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

/// Maximum live streaming hash/HMAC handles per runtime store. When a
/// long-running daemon creates more than this many handles without finalizing
/// older ones, the oldest slot in the FIFO ring is evicted in O(1) so
/// `createHash` / `createHmac` stay bounded in memory without ever bricking.
const MAX_HASH_HANDLES: usize = 1024;

/// One handle slot. A handle is either a plain digest (SHA-2 family,
/// MD5) or a keyed HMAC. `update` and `finalize` dispatch to whichever.
#[derive(Clone)]
pub enum HashHandleKind {
    Digest(DigestState),
    Hmac(HmacState),
}

#[derive(Default)]
pub struct HashHandleStore {
    states: HopscotchMap<u64, HashHandleKind>,
    next_id: AtomicU64,
    /// Fixed-size FIFO ring tracking the most recent `MAX_HASH_HANDLES`
    /// allocated ids. Lazily allocated on first `open_*` so thrusts that
    /// never open streaming hashes pay zero heap allocation.
    ring: OnceLock<Box<[AtomicU64]>>,
}

impl HashHandleStore {
    pub fn new() -> Self {
        Self::default()
    }

    fn insert_bounded(&self, kind: HashHandleKind) -> u64 {
        let id = self.alloc_id();
        let ring = self
            .ring
            .get_or_init(|| (0..MAX_HASH_HANDLES).map(|_| AtomicU64::new(0)).collect());
        let slot = ((id - 1) as usize) % MAX_HASH_HANDLES;
        let evicted = ring[slot].swap(id, Ordering::AcqRel);
        if evicted != 0 {
            let _ = self.states.remove(&evicted);
        }
        self.states.insert(id, kind);
        id
    }

    /// Open a plain-digest handle. `algorithm` is a hash name
    /// (`sha256`, `sha384`, `sha512`, `md5`).
    pub fn open_digest(&self, algorithm: &str) -> Result<u64> {
        let state = DigestState::new(algorithm)?;
        Ok(self.insert_bounded(HashHandleKind::Digest(state)))
    }

    /// Open a keyed HMAC handle. `algorithm` is a hash name; `key` is
    /// the HMAC key bytes.
    pub fn open_hmac(&self, algorithm: &str, key: &[u8]) -> Result<u64> {
        let state = HmacState::new(algorithm, key)?;
        Ok(self.insert_bounded(HashHandleKind::Hmac(state)))
    }

    pub fn update(&self, handle: u64, data: &[u8]) -> Result<()> {
        let mut kind = self
            .states
            .get(&handle)
            .ok_or_else(|| AfterburnerError::Host(format!("hash handle {handle} not found")))?;
        match &mut kind {
            HashHandleKind::Digest(d) => d.update(data),
            HashHandleKind::Hmac(h) => h.update(data),
        }
        self.states.insert(handle, kind);
        Ok(())
    }

    /// Consume the handle and return the finalized digest bytes. Both
    /// digest and HMAC paths return the raw bytes - encoding (hex /
    /// base64) is the caller's job, same as the `hash()` one-shot.
    pub fn finalize(&self, handle: u64) -> Result<Vec<u8>> {
        let kind = self
            .states
            .remove(&handle)
            .ok_or_else(|| AfterburnerError::Host(format!("hash handle {handle} not found")))?;
        Ok(match kind {
            HashHandleKind::Digest(d) => d.finalize_bytes(),
            HashHandleKind::Hmac(h) => h.finalize_bytes(),
        })
    }

    fn alloc_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed) + 1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn abandoned_handles_evict_oldest_without_bricking_create_hash() {
        let store = HashHandleStore::new();
        let mut first_batch = Vec::new();
        for _ in 0..(MAX_HASH_HANDLES + 64) {
            let id = store
                .open_digest("sha256")
                .expect("open_digest must succeed");
            first_batch.push(id);
        }
        // The oldest 64 abandoned handles were evicted to keep the table bounded.
        for &evicted_id in &first_batch[..64] {
            assert!(
                store.finalize(evicted_id).is_err(),
                "expected handle {evicted_id} to have been evicted"
            );
        }
        // Newer handles remain valid and compute accurate digests.
        let latest = *first_batch.last().unwrap();
        store.update(latest, b"hello").expect("update latest");
        let digest = store.finalize(latest).expect("finalize latest");
        assert_eq!(digest.len(), 32);
    }
}
