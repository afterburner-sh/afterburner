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

use crate::bounded_handles::{BoundedHandles, handle_gone};
use crate::crypto_host::{DigestState, HmacState};
use afterburner_core::Result;

/// One handle slot. A handle is either a plain digest (SHA-2 family,
/// MD5) or a keyed HMAC. `update` and `finalize` dispatch to whichever.
#[derive(Clone)]
pub enum HashHandleKind {
    Digest(DigestState),
    Hmac(HmacState),
}

/// Live handles are capped (see `bounded_handles`): opening one
/// past the cap evicts the oldest live handle, so a daemon that abandons
/// handles stays bounded without ever bricking `createHash` / `createHmac`.
#[derive(Default)]
pub struct HashHandleStore {
    handles: BoundedHandles<HashHandleKind>,
}

impl HashHandleStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Open a plain-digest handle. `algorithm` is a hash name
    /// (`sha256`, `sha384`, `sha512`, `md5`).
    pub fn open_digest(&self, algorithm: &str) -> Result<u64> {
        let state = DigestState::new(algorithm)?;
        Ok(self.handles.insert(HashHandleKind::Digest(state)))
    }

    /// Open a keyed HMAC handle. `algorithm` is a hash name; `key` is
    /// the HMAC key bytes.
    pub fn open_hmac(&self, algorithm: &str, key: &[u8]) -> Result<u64> {
        let state = HmacState::new(algorithm, key)?;
        Ok(self.handles.insert(HashHandleKind::Hmac(state)))
    }

    pub fn update(&self, handle: u64, data: &[u8]) -> Result<()> {
        let mut kind = self
            .handles
            .get(handle)
            .ok_or_else(|| handle_gone("hash", handle))?;
        match &mut kind {
            HashHandleKind::Digest(d) => d.update(data),
            HashHandleKind::Hmac(h) => h.update(data),
        }
        self.handles.replace(handle, kind);
        Ok(())
    }

    /// Consume the handle and return the finalized digest bytes. Both
    /// digest and HMAC paths return the raw bytes - encoding (hex /
    /// base64) is the caller's job, same as the `hash()` one-shot.
    pub fn finalize(&self, handle: u64) -> Result<Vec<u8>> {
        let kind = self
            .handles
            .remove(handle)
            .ok_or_else(|| handle_gone("hash", handle))?;
        Ok(match kind {
            HashHandleKind::Digest(d) => d.finalize_bytes(),
            HashHandleKind::Hmac(h) => h.finalize_bytes(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::bounded_handles::MAX_STREAMING_HANDLES;

    #[test]
    fn abandoned_handles_evict_oldest_without_bricking_create_hash() {
        let store = HashHandleStore::new();
        let ids: Vec<u64> = (0..MAX_STREAMING_HANDLES + 64)
            .map(|_| store.open_digest("sha256").expect("open_digest"))
            .collect();
        for &evicted_id in &ids[..64] {
            assert!(store.finalize(evicted_id).is_err());
        }
        let latest = *ids.last().unwrap();
        store.update(latest, b"hello").expect("update latest");
        assert_eq!(store.finalize(latest).expect("finalize latest").len(), 32);
    }

    #[test]
    fn long_lived_handle_survives_two_thousand_others() {
        let store = HashHandleStore::new();
        let keeper = store.open_digest("sha256").expect("open keeper");
        for _ in 0..2000 {
            let id = store.open_digest("sha256").expect("open");
            store.finalize(id).expect("finalize");
        }
        store.update(keeper, b"hello").expect("keeper still open");
        assert_eq!(store.finalize(keeper).expect("finalize keeper").len(), 32);
    }

    #[test]
    fn a_gone_handle_says_so_and_names_the_cap() {
        let msg = HashHandleStore::new().finalize(7).unwrap_err().to_string();
        assert!(msg.contains("hash handle 7 is not open"), "{msg}");
        assert!(msg.contains("1024"), "{msg}");
    }
}
