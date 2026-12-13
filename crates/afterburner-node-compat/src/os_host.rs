// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 vertexclique
// Licensed under the Business Source License 1.1.
// Change Date: 10 years after this version's release. Change License: Apache-2.0.

//! `os.*` host functions. Platform and architecture stay unrestricted;
//! environment-derived values (`home_dir`, `tmpdir`, `hostname`) consult
//! `Manifold::env` via `*_for` and return fixed sealed fallbacks when host
//! env access is not granted.

use afterburner_core::EnvAccess;

fn env_allows(env: &EnvAccess, key: &str) -> bool {
    match env {
        EnvAccess::None => false,
        EnvAccess::AllowList(keys) => keys.iter().any(|k| k == key),
        EnvAccess::Full => true,
    }
}

pub fn platform() -> &'static str {
    std::env::consts::OS
}

pub fn arch() -> &'static str {
    std::env::consts::ARCH
}

pub fn hostname() -> String {
    hostname_for(&EnvAccess::Full)
}

pub fn hostname_for(env: &EnvAccess) -> String {
    if env_allows(env, "HOSTNAME")
        && let Ok(v) = std::env::var("HOSTNAME")
    {
        return v;
    }
    if env_allows(env, "COMPUTERNAME")
        && let Ok(v) = std::env::var("COMPUTERNAME")
    {
        return v;
    }
    "afterburner".into()
}

pub fn tmpdir() -> String {
    tmpdir_for(&EnvAccess::Full)
}

pub fn tmpdir_for(env: &EnvAccess) -> String {
    if matches!(env, EnvAccess::Full) {
        return std::env::temp_dir().to_string_lossy().into_owned();
    }
    for key in ["TMPDIR", "TEMP", "TMP"] {
        if env_allows(env, key)
            && let Ok(v) = std::env::var(key)
            && !v.is_empty()
        {
            return v;
        }
    }
    "/tmp".into()
}

pub fn cpus() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
}

pub fn total_mem() -> u64 {
    // Conservative default - getting accurate total memory cross-platform
    // requires platform-specific syscalls we're not pulling in for Phase 2.
    0
}

pub fn free_mem() -> u64 {
    0
}

pub fn home_dir() -> String {
    home_dir_for(&EnvAccess::Full)
}

pub fn home_dir_for(env: &EnvAccess) -> String {
    if env_allows(env, "HOME")
        && let Ok(v) = std::env::var("HOME")
        && !v.is_empty()
    {
        return v;
    }
    if env_allows(env, "USERPROFILE")
        && let Ok(v) = std::env::var("USERPROFILE")
        && !v.is_empty()
    {
        return v;
    }
    "/".into()
}

pub fn uptime() -> u64 {
    0
}
