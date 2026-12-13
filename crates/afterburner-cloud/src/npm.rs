// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 vertexclique

//! Native npm installer.
//!
//! `burn install` resolves and caches a package's `[npm]` dependencies
//! WITHOUT a Node toolchain on the host - a self-contained registry client:
//! fetch packument -> pick the max version satisfying the range -> download
//! the tarball -> verify integrity -> extract into the content-addressed npm
//! cache -> recurse into that package's own `dependencies`. The runtime
//! linker (`Afb::linked_source`) mounts the cached trees into the sandbox's
//! virtual `node_modules`.
//!
//! Security:
//! * **Integrity-verified.** Each tarball is checked against `dist.integrity`
//!   (sha512 SRI, closes G2) when present, falling back to `dist.shasum`
//!   (sha1) for older packages that lack it.
//! * **No native code.** Every extracted file is run through the
//!   native-artifact gate ([`afterburner_afb::native`]); a `.node`/`.so`/
//!   `binding.gyp`/etc. aborts the install, naming the package + file.
//! * **No install scripts.** Tarballs are extracted as data; npm lifecycle
//!   scripts (`postinstall`, ...) are never executed - the usual npm supply-
//!   chain RCE vector simply does not exist here.
//! * **Bounded.** Per-tarball size cap; path-escape / symlink entries are
//!   refused by the extractor.

use crate::ecosystem::{
    self, EcosystemClient, EcosystemPackage, EcosystemRelease, EcosystemResolution,
};
use crate::error::{CloudError, Result};
use semver::{Version, VersionReq};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::PathBuf;

/// Default public npm registry base (no trailing slash).
pub const DEFAULT_NPM_REGISTRY: &str = "https://registry.npmjs.org";

/// Hard ceiling on a single decompressed tarball (defense-in-depth; npm's
/// own unpacked-size cap is 512 MiB, we are far stricter for sandbox use).
const MAX_TARBALL_UNCOMPRESSED: u64 = 64 * 1024 * 1024;
const MAX_TARBALL_COMPRESSED: u64 = 24 * 1024 * 1024;

/// A resolved + extracted npm package. Type alias for the shared type so
/// external callers keep the same API.
pub type NpmPackage = EcosystemPackage;

/// The full resolved npm closure for a package's `[npm]` section. Type alias
/// for the shared resolution type.
pub type NpmResolution = EcosystemResolution;

/// A registry client over `ureq`. `base` lets tests point at a mock.
pub struct NpmClient {
    agent: ureq::Agent,
    base: String,
}

impl NpmClient {
    pub fn new(base: impl Into<String>) -> Self {
        let agent = ecosystem::registry_agent();
        Self {
            agent,
            base: base.into().trim_end_matches('/').to_string(),
        }
    }

    pub fn public() -> Self {
        Self::new(DEFAULT_NPM_REGISTRY)
    }

    /// Resolve a `[npm]` section (name -> semver range) and its full
    /// transitive `dependencies` closure into extracted, integrity-checked
    /// packages. Delegates to the shared [`ecosystem::resolve_all`] walk.
    pub fn resolve_all(&self, roots: &BTreeMap<String, String>) -> Result<NpmResolution> {
        ecosystem::resolve_all(self, roots)
    }

    /// Resolve like [`Self::resolve_all`], but install exactly the versions
    /// `pins` records, verifying each download against the pinned integrity.
    pub fn resolve_locked(
        &self,
        roots: &BTreeMap<String, String>,
        pins: &ecosystem::Pins,
    ) -> Result<NpmResolution> {
        ecosystem::resolve_locked(self, roots, pins)
    }
}

// ---- EcosystemClient impl --------------------------------------------------

impl EcosystemClient for NpmClient {
    fn versions(&self, name: &str) -> Result<Vec<EcosystemRelease>> {
        let pack = self.fetch_packument(name)?;
        // Sort ascending so pick_release (which takes the last satisfying) picks the highest.
        let mut releases: Vec<EcosystemRelease> = pack
            .versions
            .iter()
            .map(|(vstr, entry)| EcosystemRelease {
                version: vstr.clone(),
                artifact_url: entry.dist.tarball.clone(),
                // Prefer sha512 SRI (dist.integrity) over the sha1 shasum (G2).
                integrity: entry.dist.sri().to_string(),
                deps: entry.dependencies.clone(),
            })
            .collect();
        releases.sort_by(|a, b| {
            let va = Version::parse(&a.version);
            let vb = Version::parse(&b.version);
            match (va, vb) {
                (Ok(a), Ok(b)) => a.cmp(&b),
                (Ok(_), Err(_)) => std::cmp::Ordering::Greater,
                (Err(_), Ok(_)) => std::cmp::Ordering::Less,
                (Err(_), Err(_)) => a.version.cmp(&b.version),
            }
        });
        Ok(releases)
    }

    fn fetch_artifact(&self, rel: &EcosystemRelease) -> Result<Vec<u8>> {
        let bytes = ecosystem::download_capped(
            &self.agent,
            &rel.artifact_url,
            MAX_TARBALL_COMPRESSED,
            &rel.artifact_url,
        )?;
        // Use the stronger verifier when the integrity field is an SRI string
        // (sha512- or sha256-prefix); fall back to sha1 for legacy entries.
        verify_integrity(&rel.artifact_url, &rel.integrity, &bytes)?;
        Ok(bytes)
    }

    fn satisfies(&self, version: &str, spec: &str) -> bool {
        satisfies(version, spec)
    }

    fn extract(&self, name: &str, bytes: &[u8]) -> Result<BTreeMap<String, Vec<u8>>> {
        extract_tarball(name, bytes)
    }

    fn cache_key(&self, name: &str, version: &str) -> String {
        // Flatten any `/` in scoped package names to `+`.
        let safe = name.replace('/', "+");
        format!("{safe}@{version}")
    }

    fn cache_root(&self) -> Result<PathBuf> {
        npm_cache_root()
    }

    fn ecosystem_name(&self) -> &'static str {
        "npm"
    }
}

// ---- private npm fetch helpers ---------------------------------------------

impl NpmClient {
    fn fetch_packument(&self, name: &str) -> Result<Packument> {
        let url = format!("{}/{}", self.base, encode_name(name));
        let resp = self
            .agent
            .get(&url)
            // the abbreviated packument is smaller + faster
            .header(
                "accept",
                "application/vnd.npm.install-v1+json, application/json",
            )
            .call()
            .map_err(|e| ecosystem::map_ureq(name, e))?;
        let mut body = String::new();
        resp.into_body()
            .into_reader()
            .take(MAX_TARBALL_COMPRESSED)
            .read_to_string(&mut body)
            .map_err(CloudError::Io)?;
        serde_json::from_str(&body)
            .map_err(|e| CloudError::Decode(format!("packument for {name}: {e}")))
    }
}

// ---- packument model -------------------------------------------------------

#[derive(serde::Deserialize)]
struct Packument {
    #[serde(default)]
    versions: BTreeMap<String, VersionEntry>,
}

#[derive(serde::Deserialize)]
struct VersionEntry {
    dist: Dist,
    #[serde(default)]
    dependencies: BTreeMap<String, String>,
}

#[derive(serde::Deserialize, Clone)]
struct Dist {
    tarball: String,
    /// Modern SRI field (sha512 or sha256): `"sha512-<base64>"`.  Preferred
    /// over `shasum` when present (closes G2).
    #[serde(default)]
    integrity: String,
    /// Legacy SHA-1 hex field.  Used only when `integrity` is absent.
    #[serde(default)]
    shasum: String,
}

impl Dist {
    /// Return the canonical SRI integrity string to store in the lockfile and
    /// to use for verification.  Prefers `integrity` (sha512) over the sha1
    /// `shasum` fallback.
    fn sri(&self) -> &str {
        if !self.integrity.is_empty() {
            &self.integrity
        } else {
            &self.shasum
        }
    }
}

/// Whether `version` satisfies npm `range`.
fn satisfies(version: &str, range: &str) -> bool {
    match (Version::parse(version), parse_range(range)) {
        (Ok(v), Some(r)) => r.matches(&v),
        _ => false,
    }
}

/// An npm range: an OR (`||`) of AND groups. The `semver` crate models one
/// AND group; npm composes them (`^9.14.0 || ^10.1.0` is how fastify pins
/// pino), so a full range is a list of alternatives.
struct NpmReq(Vec<VersionReq>);

impl NpmReq {
    fn matches(&self, v: &Version) -> bool {
        self.0.iter().any(|r| r.matches(v))
    }
}

/// Parse an npm range. Handles `*`/empty/`latest` as "any", `||`
/// alternatives, hyphen ranges (`1.2.3 - 2.0.0`), and space-separated AND
/// comparators (`>=1.2.3 <2`, which the `semver` crate wants comma-joined).
/// `^`, `~`, plain comparators, and `x` wildcards parse natively.
fn parse_range(range: &str) -> Option<NpmReq> {
    let r = range.trim();
    if r.is_empty() || r == "*" || r == "latest" || r == "x" || r == "X" {
        return Some(NpmReq(vec![VersionReq::STAR]));
    }
    let mut alts = Vec::new();
    for alt in r.split("||") {
        let alt = alt.trim();
        if alt.is_empty() {
            // npm treats an empty alternative as "any".
            alts.push(VersionReq::STAR);
        } else {
            alts.push(parse_and_group(alt)?);
        }
    }
    Some(NpmReq(alts))
}

/// One `||`-free AND group into the `semver` crate's comma form.
fn parse_and_group(alt: &str) -> Option<VersionReq> {
    // Hyphen range: `A - B` (the spaces are mandatory in npm).
    if let Some((a, b)) = alt.split_once(" - ") {
        return VersionReq::parse(&format!(">={}, <={}", a.trim(), b.trim())).ok();
    }
    // npm separates AND comparators with whitespace and allows a space
    // between operator and version (`>= 1.2.3`); rejoin those, then
    // comma-join for the `semver` crate.
    let parts: Vec<&str> = alt.split_whitespace().collect();
    let mut comps: Vec<String> = Vec::new();
    let mut i = 0;
    while i < parts.len() {
        let p = parts[i];
        if matches!(p, ">" | ">=" | "<" | "<=" | "=" | "^" | "~") && i + 1 < parts.len() {
            comps.push(format!("{}{}", p, parts[i + 1]));
            i += 2;
        } else {
            comps.push(p.to_string());
            i += 1;
        }
    }
    VersionReq::parse(&comps.join(", ")).ok()
}

/// `@scope/name` -> `@scope%2fname` for the registry path.
fn encode_name(name: &str) -> String {
    name.replacen('/', "%2f", 1)
}

// ---- integrity + extraction ------------------------------------------------

/// Verify `bytes` against `integrity`, which is either:
/// - An SRI string (`"sha512-<base64>"` or `"sha256-<base64>"`): the modern
///   npm lockfile v3 format (closes G2).
/// - A bare hex sha1 string: the legacy `dist.shasum` field for older packages.
///
/// The SRI form is strongly preferred.  A sha1-only record is accepted as-is
/// because the npm registry still publishes sha1 for packages that pre-date
/// the integrity field, and refusing them would block installs.  New packages
/// always have sha512; the lockfile records whichever form was used.
pub fn verify_integrity(ctx: &str, integrity: &str, bytes: &[u8]) -> Result<()> {
    if integrity.is_empty() {
        return Err(CloudError::Package(format!(
            "npm {ctx}: registry returned no integrity field (dist.integrity or dist.shasum)"
        )));
    }
    if let Some(b64) = integrity.strip_prefix("sha512-") {
        use sha2::{Digest, Sha512};
        let got = sha2_base64(&Sha512::digest(bytes));
        if got != b64 {
            return Err(CloudError::DigestMismatch {
                expected: format!("sha512-{b64} ({ctx})"),
                got: format!("sha512-{got}"),
            });
        }
        return Ok(());
    }
    if let Some(b64) = integrity.strip_prefix("sha256-") {
        use sha2::{Digest, Sha256};
        let got = sha2_base64(&Sha256::digest(bytes));
        if got != b64 {
            return Err(CloudError::DigestMismatch {
                expected: format!("sha256-{b64} ({ctx})"),
                got: format!("sha256-{got}"),
            });
        }
        return Ok(());
    }
    // Legacy sha1 hex fallback (dist.shasum).
    use sha1::{Digest, Sha1};
    let got = hex_lower(&Sha1::digest(bytes));
    if !got.eq_ignore_ascii_case(integrity) {
        return Err(CloudError::DigestMismatch {
            expected: format!("sha1:{integrity} ({ctx})"),
            got: format!("sha1:{got}"),
        });
    }
    Ok(())
}

/// Verify a sha1 shasum for a named package version (used by legacy callers).
pub fn verify_shasum(name: &str, version: &str, shasum: &str, bytes: &[u8]) -> Result<()> {
    verify_integrity(&format!("{name}@{version}"), shasum, bytes)
}

/// Standard-library-free base64 encode (standard alphabet, padded).
fn sha2_base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let (a, b, c) = (
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        );
        let n = (u32::from(a) << 16) | (u32::from(b) << 8) | u32::from(c);
        out.push(ALPHABET[((n >> 18) & 0x3F) as usize] as char);
        out.push(ALPHABET[((n >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(ALPHABET[((n >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[(n & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Decompress + untar an npm tarball, stripping the leading `package/`
/// prefix every npm tarball carries. Refuses symlinks, path escapes, and
/// over-cap payloads.
fn extract_tarball(name: &str, gz: &[u8]) -> Result<BTreeMap<String, Vec<u8>>> {
    let dec = flate2::read::GzDecoder::new(gz);
    let mut ar = tar::Archive::new(dec.take(MAX_TARBALL_UNCOMPRESSED));
    let mut out: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut total: u64 = 0;
    for entry in ar
        .entries()
        .map_err(|e| CloudError::Package(format!("npm {name}: {e}")))?
    {
        let mut entry = entry.map_err(|e| CloudError::Package(format!("npm {name}: {e}")))?;
        let etype = entry.header().entry_type();
        if etype.is_symlink() || etype.is_hard_link() {
            return Err(CloudError::Package(format!(
                "npm {name}: refusing link entry in tarball"
            )));
        }
        if !etype.is_file() {
            continue;
        }
        let path = entry
            .path()
            .map_err(|e| CloudError::Package(format!("npm {name}: {e}")))?
            .to_string_lossy()
            .replace('\\', "/");
        // strip the conventional leading "package/"
        let rel = path.strip_prefix("package/").unwrap_or(&path).to_string();
        if rel.is_empty() || rel.starts_with('/') || rel.split('/').any(|c| c == "..") {
            return Err(CloudError::Package(format!(
                "npm {name}: unsafe path {path:?} in tarball"
            )));
        }
        let mut data = Vec::new();
        entry.read_to_end(&mut data).map_err(CloudError::Io)?;
        total += data.len() as u64;
        if total > MAX_TARBALL_UNCOMPRESSED {
            return Err(CloudError::Package(format!(
                "npm {name}: tarball exceeds the {MAX_TARBALL_UNCOMPRESSED}-byte unpacked limit"
            )));
        }
        out.insert(rel, data);
    }
    if out.is_empty() {
        return Err(CloudError::Package(format!("npm {name}: empty tarball")));
    }
    Ok(out)
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

// ---- on-disk npm cache (thin wrappers over ecosystem cache) ----------------

/// `~/.cache/burn/npm`.
pub fn npm_cache_root() -> Result<PathBuf> {
    let dir = dirs::cache_dir().ok_or(CloudError::NoCacheDir)?;
    Ok(dir.join("burn").join("npm"))
}

/// Directory for an extracted `name@version` (name slashes flattened).
pub fn npm_cache_dir(name: &str, version: &str) -> Result<PathBuf> {
    Ok(npm_cache_root()?.join(format!("{safe}@{version}", safe = name.replace('/', "+"))))
}

/// Write a resolved package's files into the cache. Thin wrapper over
/// [`ecosystem::store_artifact`].
pub fn store_npm(pkg: &NpmPackage) -> Result<PathBuf> {
    // vertexia: uses a temporary NpmClient as the cache-root/key provider;
    // if a dedicated cache type is added later, pass it directly.
    let client = NpmClient::new(DEFAULT_NPM_REGISTRY);
    ecosystem::store_artifact(&client, pkg)
}

/// Load a cached package's files. Thin wrapper over [`ecosystem::load_artifact`].
pub fn load_npm(name: &str, version: &str) -> Result<Option<BTreeMap<String, Vec<u8>>>> {
    let client = NpmClient::new(DEFAULT_NPM_REGISTRY);
    ecosystem::load_artifact(&client, name, version)
}

// ---- node_modules linking (the dev-loop materializer) ----------------------

/// Materialize `dir/node_modules` from the cache with npm's tree
/// semantics. Hoisted names land flat, each a symlink into the
/// content-addressed cache (a copy on platforms without symlinks). A
/// package whose resolved dep differs from what lexical walk-up would
/// find is materialized as a COPY owning a nested `node_modules` with the
/// override - the cache stays immutable, the layout stays npm-shaped.
/// This is the cargo model: `node_modules` is a build artifact next to
/// the manifest - never packed into the `.afb` - and `burn clean` removes
/// it.
pub fn link_node_modules(res: &NpmResolution, dir: &std::path::Path) -> Result<()> {
    let nm = dir.join("node_modules");
    std::fs::create_dir_all(&nm).map_err(CloudError::Io)?;
    let scope = res.hoisted.clone();
    for (name, version) in &res.hoisted {
        place(res, name, version, &nm, &scope, 0)?;
    }
    Ok(())
}

/// Place one `name@version` at `nm/name`. `scope` maps each dep name to
/// the version lexical walk-up resolves to at this level; deps whose
/// resolved edge differs become nested overrides (and, mirroring npm's
/// layout, sibling overrides shadow the hoisted level for each other).
fn place(
    res: &NpmResolution,
    name: &str,
    version: &str,
    nm: &std::path::Path,
    scope: &BTreeMap<String, String>,
    depth: u32,
) -> Result<()> {
    if depth > 32 {
        return Err(CloudError::Resolve(format!(
            "npm override nesting exceeds 32 levels at {name}@{version} (dependency cycle?)"
        )));
    }
    let target = npm_cache_dir(name, version)?;
    let link = nm.join(name);
    if let Some(parent) = link.parent() {
        std::fs::create_dir_all(parent).map_err(CloudError::Io)?;
    }
    // Replace whatever is there (older version link, stale copy).
    let _ = std::fs::remove_file(&link);
    let _ = std::fs::remove_dir_all(&link);

    let key = format!("{name}@{version}");
    let overrides: Vec<(&String, &String)> = res
        .edges
        .get(&key)
        .map(|deps| {
            deps.iter()
                .filter(|(dn, dv)| scope.get(*dn) != Some(dv))
                .collect()
        })
        .unwrap_or_default();

    if overrides.is_empty() {
        #[cfg(unix)]
        std::os::unix::fs::symlink(&target, &link).map_err(CloudError::Io)?;
        #[cfg(not(unix))]
        copy_dir_recursive(&target, &link)?;
        return Ok(());
    }
    // Conflicting deps: this package needs its own nested node_modules,
    // so it must be a real directory (the cache copy stays pristine).
    copy_dir_recursive(&target, &link)?;
    let nested = link.join("node_modules");
    std::fs::create_dir_all(&nested).map_err(CloudError::Io)?;
    let mut inner_scope = scope.clone();
    for (dn, dv) in &overrides {
        inner_scope.insert((*dn).clone(), (*dv).clone());
    }
    for (dn, dv) in overrides {
        place(res, dn, dv, &nested, &inner_scope, depth + 1)?;
    }
    Ok(())
}

/// Recursive dir copy - the non-unix fallback for cache linking (also
/// used by `cache::link_dir`).
#[cfg(not(unix))]
pub(crate) fn copy_dir_for_link(from: &std::path::Path, to: &std::path::Path) -> Result<()> {
    copy_dir_recursive(from, to)
}

fn copy_dir_recursive(from: &std::path::Path, to: &std::path::Path) -> Result<()> {
    std::fs::create_dir_all(to).map_err(CloudError::Io)?;
    for entry in std::fs::read_dir(from).map_err(CloudError::Io)? {
        let entry = entry.map_err(CloudError::Io)?;
        let dst = to.join(entry.file_name());
        if entry.file_type().map_err(CloudError::Io)?.is_dir() {
            copy_dir_recursive(&entry.path(), &dst)?;
        } else {
            std::fs::copy(entry.path(), &dst).map_err(CloudError::Io)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn range_parsing() {
        assert!(satisfies("1.2.3", "^1.0.0"));
        assert!(satisfies("1.9.9", "^1.2"));
        assert!(!satisfies("2.0.0", "^1.0.0"));
        assert!(satisfies("3.1.0", "*"));
        assert!(satisfies("4.5.6", ""));
        assert!(satisfies("1.0.0", "~1.0.0"));
        assert!(!satisfies("1.1.0", "~1.0.0"));
    }

    #[test]
    fn range_parsing_npm_compositions() {
        // OR alternatives (fastify pins pino exactly like this).
        assert!(satisfies("9.20.1", "^9.14.0 || ^10.1.0"));
        assert!(satisfies("10.2.0", "^9.14.0 || ^10.1.0"));
        assert!(!satisfies("8.0.0", "^9.14.0 || ^10.1.0"));
        assert!(!satisfies("10.0.0", "^9.14.0 || ^10.1.0"));
        // Hyphen range.
        assert!(satisfies("1.5.0", "1.2.3 - 2.0.0"));
        assert!(!satisfies("2.1.0", "1.2.3 - 2.0.0"));
        // Space-separated AND comparators, with and without operator gaps.
        assert!(satisfies("1.5.0", ">=1.2.3 <2"));
        assert!(!satisfies("2.0.0", ">=1.2.3 <2"));
        assert!(satisfies("1.5.0", ">= 1.2.3 < 2"));
    }

    #[test]
    fn scoped_name_encoding() {
        assert_eq!(encode_name("@scope/pkg"), "@scope%2fpkg");
        assert_eq!(encode_name("leftpad"), "leftpad");
    }

    #[test]
    fn extract_strips_package_prefix_and_rejects_escape() {
        // Build a tiny gzipped tar in-memory.
        let mut tar_buf = Vec::new();
        {
            let mut b = tar::Builder::new(&mut tar_buf);
            let body = b"module.exports = 1;";
            let mut h = tar::Header::new_gnu();
            h.set_size(body.len() as u64);
            h.set_mode(0o644);
            h.set_cksum();
            b.append_data(&mut h, "package/index.js", &body[..])
                .unwrap();
            b.finish().unwrap();
        }
        let mut gz = Vec::new();
        {
            use flate2::write::GzEncoder;
            use std::io::Write;
            let mut e = GzEncoder::new(&mut gz, flate2::Compression::default());
            e.write_all(&tar_buf).unwrap();
            e.finish().unwrap();
        }
        let files = extract_tarball("x", &gz).unwrap();
        assert_eq!(
            files.get("index.js").map(|v| v.as_slice()),
            Some(&b"module.exports = 1;"[..])
        );
        assert!(!files.keys().any(|k| k.starts_with("package/")));
    }

    #[test]
    fn shasum_mismatch_is_rejected() {
        let err = verify_shasum("x", "1.0.0", "deadbeef", b"hello").unwrap_err();
        assert!(matches!(err, CloudError::DigestMismatch { .. }));
    }

    #[test]
    fn empty_shasum_refused() {
        let err = verify_shasum("x", "1.0.0", "", b"hello").unwrap_err();
        assert!(matches!(err, CloudError::Package(_)));
    }

    // ---- G2: sha512 SRI integrity (verify_integrity) -----------------------

    #[test]
    fn sri_sha512_correct_passes() {
        use sha2::{Digest, Sha512};
        let bytes = b"test content";
        let b64 = sha2_base64(&Sha512::digest(bytes));
        let integrity = format!("sha512-{b64}");
        verify_integrity("ctx", &integrity, bytes).expect("valid sha512 SRI must pass");
    }

    #[test]
    fn sri_sha512_tampered_fails() {
        use sha2::{Digest, Sha512};
        let real = b"real content";
        let b64 = sha2_base64(&Sha512::digest(real));
        let integrity = format!("sha512-{b64}");
        let err = verify_integrity("ctx", &integrity, b"TAMPERED").unwrap_err();
        assert!(
            matches!(err, CloudError::DigestMismatch { .. }),
            "tampered payload must fail: {err}"
        );
    }

    #[test]
    fn sri_sha256_correct_passes() {
        use sha2::{Digest, Sha256};
        let bytes = b"another test";
        let b64 = sha2_base64(&Sha256::digest(bytes));
        let integrity = format!("sha256-{b64}");
        verify_integrity("ctx", &integrity, bytes).expect("valid sha256 SRI must pass");
    }

    #[test]
    fn sri_sha256_tampered_fails() {
        use sha2::{Digest, Sha256};
        let real = b"real content";
        let b64 = sha2_base64(&Sha256::digest(real));
        let integrity = format!("sha256-{b64}");
        let err = verify_integrity("ctx", &integrity, b"TAMPERED").unwrap_err();
        assert!(matches!(err, CloudError::DigestMismatch { .. }), "{err}");
    }

    #[test]
    fn legacy_sha1_hex_still_accepted() {
        // The verify_integrity path falls through to sha1 for legacy shasum values.
        use sha1::{Digest, Sha1};
        let bytes = b"legacy";
        let shasum = hex_lower(&Sha1::digest(bytes));
        verify_integrity("ctx", &shasum, bytes).expect("legacy sha1 hex must still verify");
    }

    #[test]
    fn dist_sri_prefers_integrity_over_shasum() {
        let dist = Dist {
            tarball: "http://x".to_string(),
            integrity: "sha512-abc".to_string(),
            shasum: "sha1hex".to_string(),
        };
        assert_eq!(dist.sri(), "sha512-abc");
        let dist_no_integrity = Dist {
            tarball: "http://x".to_string(),
            integrity: String::new(),
            shasum: "sha1hex".to_string(),
        };
        assert_eq!(dist_no_integrity.sri(), "sha1hex");
    }
}
