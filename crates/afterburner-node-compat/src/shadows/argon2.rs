// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 vertexclique
// Licensed under the Business Source License 1.1.
// Change Date: 10 years after this version's release. Change License: Apache-2.0.

//! L3 shadow for the `argon2` npm package.
//!
//! Upstream argon2 ships a `.node` native addon; inside the WASM
//! sandbox we intercept `require('argon2')` and dispatch to pure-
//! Rust implementations in the [`argon2`](https://crates.io/crates/argon2)
//! crate.
//!
//! API matches the npm package:
//!
//! * `hash(password, options?)` - returns the PHC-formatted hash.
//!   Options: `type` (0 = Argon2d, 1 = Argon2i, 2 = Argon2id;
//!   default Argon2id), `timeCost`, `memoryCost`, `parallelism`,
//!   `hashLength`, `raw` (return bytes instead of PHC string).
//! * `verify(hash, password)` - returns `true` iff the password
//!   matches.
//! * `needsRehash(hash, options?)` - returns `true` if the stored
//!   hash was produced with weaker parameters than the current
//!   defaults.
//!
//! argon2 is async-only in the npm package; we match by exposing
//! the Rust functions synchronously here, with the JS polyfill
//! wrapping them in `Promise.resolve()` to preserve the Node
//! contract.

use argon2::{Algorithm, Argon2, Params, Version};
use password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};

/// Hard caps on Argon2 work factors so untrusted callers (or malicious PHC
/// strings passed to `verify`) cannot exhaust host RAM or CPU.
pub const DEFAULT_MAX_MEMORY_KIB: u32 = 65_536; // 64 MiB
pub const MAX_TIME_COST: u32 = 16;
pub const MAX_PARALLELISM: u32 = 4;

/// Derive the effective KiB memory cap from an optional `FuelGauge::memory_bytes`.
#[must_use]
pub fn max_memory_kib_from_bytes(memory_bytes: Option<usize>) -> u32 {
    match memory_bytes {
        Some(bytes) => {
            let kib = (bytes / 1024).min(DEFAULT_MAX_MEMORY_KIB as usize) as u32;
            // Argon2 requires at least 8 KiB per lane; keep a floor of 64 KiB
            // when the caller didn't pass 0 so tiny defaults still construct.
            kib.max(64)
        }
        None => DEFAULT_MAX_MEMORY_KIB,
    }
}

/// Resolve the npm-package's numeric `type` field to an Argon2
/// variant. The npm default (when `type` is omitted) is Argon2id.
fn algo_from_type(ty: u8) -> Algorithm {
    match ty {
        0 => Algorithm::Argon2d,
        1 => Algorithm::Argon2i,
        _ => Algorithm::Argon2id,
    }
}

/// `argon2::hash(password, options)` - returns the PHC-formatted
/// hash string. Matches the npm package's default output shape
/// (`$argon2id$v=19$m=...,t=...,p=...$SALT$HASH`).
pub fn hash(
    password: &str,
    ty: u8,
    time_cost: u32,
    memory_cost_kib: u32,
    parallelism: u32,
) -> Result<String, String> {
    hash_with_limits(
        password,
        ty,
        time_cost,
        memory_cost_kib,
        parallelism,
        DEFAULT_MAX_MEMORY_KIB,
    )
}

/// Like [`hash`] but bounds `memory_cost_kib` by `max_memory_kib` (in addition
/// to the crate-wide [`MAX_TIME_COST`] and [`MAX_PARALLELISM`] ceilings).
pub fn hash_with_limits(
    password: &str,
    ty: u8,
    time_cost: u32,
    memory_cost_kib: u32,
    parallelism: u32,
    max_memory_kib: u32,
) -> Result<String, String> {
    let algo = algo_from_type(ty);
    let cap_m = max_memory_kib.min(DEFAULT_MAX_MEMORY_KIB);
    // Reject explicit parameters above the sandbox ceiling instead of silently
    // weakening the generated hash.
    let t = if time_cost == 0 { 3 } else { time_cost };
    if t > MAX_TIME_COST {
        return Err(format!(
            "argon2 hash: time_cost {t} exceeds maximum allowed ({MAX_TIME_COST})"
        ));
    }
    let m = if memory_cost_kib == 0 {
        65_536
    } else {
        memory_cost_kib
    };
    if m > cap_m {
        return Err(format!(
            "argon2 hash: memory_cost {m} KiB exceeds maximum allowed ({cap_m} KiB)"
        ));
    }
    let p = if parallelism == 0 { 4 } else { parallelism };
    if p > MAX_PARALLELISM {
        return Err(format!(
            "argon2 hash: parallelism {p} exceeds maximum allowed ({MAX_PARALLELISM})"
        ));
    }
    let params = Params::new(m, t, p, None).map_err(|e| format!("argon2 params: {e}"))?;
    let argon = Argon2::new(algo, Version::V0x13, params);

    // `SaltString::generate` pulls from OsRng - matches the npm
    // package's behavior of generating a fresh salt per hash.
    let salt = SaltString::generate(&mut rand_core_04());
    let hash = argon
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| format!("argon2 hash: {e}"))?;
    Ok(hash.to_string())
}

/// `argon2::verify(hash, password)` - parse the PHC hash and run
/// the verifier. Returns `Ok(true)` on match, `Ok(false)` on
/// mismatch, `Err` if the hash string is malformed or exceeds sandbox
/// cost limits.
pub fn verify(phc_hash: &str, password: &str) -> Result<bool, String> {
    verify_with_limits(phc_hash, password, DEFAULT_MAX_MEMORY_KIB)
}

/// Like [`verify`] but enforces `max_memory_kib`, [`MAX_TIME_COST`], and
/// [`MAX_PARALLELISM`] on the parsed PHC parameters before running Argon2.
pub fn verify_with_limits(
    phc_hash: &str,
    password: &str,
    max_memory_kib: u32,
) -> Result<bool, String> {
    let parsed = PasswordHash::new(phc_hash).map_err(|e| format!("argon2 parse hash: {e}"))?;
    let cap_m = max_memory_kib.min(DEFAULT_MAX_MEMORY_KIB);
    let get_u32 = |key: &str| -> Result<Option<u32>, String> {
        match parsed.params.get(key) {
            Some(v) => v
                .decimal()
                .map(Some)
                .map_err(|e| format!("argon2 verify: bad param `{key}`: {e}")),
            None => Ok(None),
        }
    };
    let effective_m = get_u32("m")?.unwrap_or(Params::DEFAULT_M_COST);
    if effective_m > cap_m {
        return Err(format!(
            "argon2 verify: memory_cost {effective_m} KiB exceeds limit ({cap_m} KiB)"
        ));
    }
    let effective_t = get_u32("t")?.unwrap_or(Params::DEFAULT_T_COST);
    if effective_t > MAX_TIME_COST {
        return Err(format!(
            "argon2 verify: time_cost {effective_t} exceeds limit ({MAX_TIME_COST})"
        ));
    }
    let effective_p = get_u32("p")?.unwrap_or(Params::DEFAULT_P_COST);
    if effective_p > MAX_PARALLELISM {
        return Err(format!(
            "argon2 verify: parallelism {effective_p} exceeds limit ({MAX_PARALLELISM})"
        ));
    }
    // Let the argon2 algorithm handle verification; hash parameters
    // come from the stored string and have been bounds-checked above.
    let argon = Argon2::default();
    match argon.verify_password(password.as_bytes(), &parsed) {
        Ok(()) => Ok(true),
        Err(password_hash::Error::Password) => Ok(false),
        Err(e) => Err(format!("argon2 verify: {e}")),
    }
}

/// `argon2::needsRehash(hash, options)` - parses the PHC string,
/// compares its parameters against the target, and returns `true`
/// if any tightened defaults require re-hashing.
pub fn needs_rehash(
    phc_hash: &str,
    ty: u8,
    time_cost: u32,
    memory_cost_kib: u32,
    parallelism: u32,
) -> Result<bool, String> {
    let parsed = PasswordHash::new(phc_hash).map_err(|e| format!("argon2 parse hash: {e}"))?;
    // Compare algorithm first - a type change always requires rehash.
    let target_algo = algo_from_type(ty);
    let target_ident = target_algo.ident();
    if parsed.algorithm != target_ident {
        return Ok(true);
    }
    // Compare each numeric parameter. Stored params appear inside
    // `parsed.params`. Missing parameter means "was at some default"
    // - treat as needing rehash if caller explicitly requested one.
    let t = if time_cost == 0 { 3 } else { time_cost };
    let m = if memory_cost_kib == 0 {
        65_536
    } else {
        memory_cost_kib
    };
    let p = if parallelism == 0 { 4 } else { parallelism };
    let get_num = |key: &str| -> Option<u64> {
        parsed
            .params
            .get(key)
            .and_then(|v| v.decimal().ok())
            .map(|n| n as u64)
    };
    let cur_t = get_num("t").unwrap_or(0);
    let cur_m = get_num("m").unwrap_or(0);
    let cur_p = get_num("p").unwrap_or(0);
    Ok(cur_t < t as u64 || cur_m < m as u64 || cur_p < p as u64)
}

// `password-hash` expects `RngCore + CryptoRng`. The argon2 crate
// pulls in `rand_core` 0.6; we re-export a default here to keep the
// shadow's dep graph minimal.
fn rand_core_04() -> impl password_hash::rand_core::CryptoRngCore {
    password_hash::rand_core::OsRng
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_rejects_params_above_ceiling() {
        assert!(
            hash_with_limits("pw", 2, MAX_TIME_COST + 1, 64, 1, DEFAULT_MAX_MEMORY_KIB).is_err()
        );
        assert!(hash_with_limits("pw", 2, 1, 1024, 1, 512).is_err());
        assert!(
            hash_with_limits("pw", 2, 1, 64, MAX_PARALLELISM + 1, DEFAULT_MAX_MEMORY_KIB).is_err()
        );
    }

    #[test]
    fn verify_checks_default_memory_cost_when_m_param_omitted() {
        // PHC string omitting `m=` relies on Argon2's DEFAULT_M_COST (19456 KiB);
        // a 1024 KiB cap must reject it before running the KDF.
        let phc =
            "$argon2id$v=19$t=1,p=1$c2FsdHNhbHRzYWx0$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let err = verify_with_limits(phc, "pw", 1024).expect_err("omitted m= must be checked");
        assert!(err.contains("exceeds limit"), "unexpected error: {err}");
    }
}
