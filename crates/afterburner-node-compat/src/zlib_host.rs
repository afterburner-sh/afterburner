// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 vertexclique
// Licensed under the Business Source License 1.1.
// Change Date: 10 years after this version's release. Change License: Apache-2.0.

//! `zlib.*` host functions. Compute-only; no `Manifold` gate. Covers the
//! four sync variants `scripts` actually reach for: raw deflate/inflate
//! and gzip/gunzip. Async callback + stream variants layer on top in the
//! JS polyfill.

use afterburner_core::{AfterburnerError, Result};
use flate2::Compression;
use flate2::read::{DeflateDecoder, GzDecoder};
use flate2::write::{DeflateEncoder, GzEncoder};
use std::io::{Read, Write};

/// Default upper bound on decompressed output (16 MiB). Defends against
/// zip/gzip/zstd/brotli decompression bombs exhausting host RAM outside
/// the WASM linear-memory limiter.
pub const DEFAULT_MAX_DECOMPRESS: usize = 16 * 1024 * 1024;

fn read_capped<R: Read>(reader: R, max_output: usize, op: &str) -> Result<Vec<u8>> {
    let limit = max_output.saturating_add(1) as u64;
    let mut out = Vec::new();
    reader
        .take(limit)
        .read_to_end(&mut out)
        .map_err(|e| AfterburnerError::Host(format!("{op}: {e}")))?;
    if out.len() > max_output {
        return Err(AfterburnerError::Host(format!(
            "{op}: decompressed output exceeds {max_output} byte limit"
        )));
    }
    Ok(out)
}

pub fn deflate_sync(data: &[u8]) -> Result<Vec<u8>> {
    let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data)
        .map_err(|e| AfterburnerError::Host(format!("zlib.deflateSync: {e}")))?;
    enc.finish()
        .map_err(|e| AfterburnerError::Host(format!("zlib.deflateSync: {e}")))
}

pub fn inflate_sync(data: &[u8]) -> Result<Vec<u8>> {
    inflate_sync_capped(data, DEFAULT_MAX_DECOMPRESS)
}

pub fn inflate_sync_capped(data: &[u8], max_output: usize) -> Result<Vec<u8>> {
    read_capped(DeflateDecoder::new(data), max_output, "zlib.inflateSync")
}

pub fn gzip_sync(data: &[u8]) -> Result<Vec<u8>> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data)
        .map_err(|e| AfterburnerError::Host(format!("zlib.gzipSync: {e}")))?;
    enc.finish()
        .map_err(|e| AfterburnerError::Host(format!("zlib.gzipSync: {e}")))
}

pub fn gunzip_sync(data: &[u8]) -> Result<Vec<u8>> {
    gunzip_sync_capped(data, DEFAULT_MAX_DECOMPRESS)
}

pub fn gunzip_sync_capped(data: &[u8], max_output: usize) -> Result<Vec<u8>> {
    read_capped(GzDecoder::new(data), max_output, "zlib.gunzipSync")
}

/// `zlib.zstdCompressSync` (Node 24+ stable). Default compression
/// level (3) matches Node's default. The host-side `zstd` crate
/// links a statically-bundled libzstd, so no system dependency.
pub fn zstd_compress_sync(data: &[u8]) -> Result<Vec<u8>> {
    zstd::stream::encode_all(data, 3)
        .map_err(|e| AfterburnerError::Host(format!("zlib.zstdCompressSync: {e}")))
}

/// `zlib.zstdDecompressSync` (Node 24+ stable).
pub fn zstd_decompress_sync(data: &[u8]) -> Result<Vec<u8>> {
    zstd_decompress_sync_capped(data, DEFAULT_MAX_DECOMPRESS)
}

pub fn zstd_decompress_sync_capped(data: &[u8], max_output: usize) -> Result<Vec<u8>> {
    let dec = zstd::stream::read::Decoder::new(data)
        .map_err(|e| AfterburnerError::Host(format!("zlib.zstdDecompressSync: {e}")))?;
    read_capped(dec, max_output, "zlib.zstdDecompressSync")
}

/// `zlib.brotliCompressSync` - pure-Rust brotli encoder. Quality 4
/// matches Node's default (`BROTLI_PARAM_QUALITY = 11` is the libuv
/// default but at the cost of ~10× CPU vs gzip - Node 22 ships with
/// the same library and Node's docs note "quality < 5 is recommended
/// for runtime compression"; 4 is a balanced default).
pub fn brotli_compress_sync(data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(data.len());
    let mut reader = data;
    brotli::BrotliCompress(
        &mut reader,
        &mut out,
        &brotli::enc::BrotliEncoderParams {
            quality: 4,
            lgwin: 22,
            ..Default::default()
        },
    )
    .map_err(|e| AfterburnerError::Host(format!("zlib.brotliCompressSync: {e}")))?;
    Ok(out)
}

/// `zlib.brotliDecompressSync`.
pub fn brotli_decompress_sync(data: &[u8]) -> Result<Vec<u8>> {
    brotli_decompress_sync_capped(data, DEFAULT_MAX_DECOMPRESS)
}

pub fn brotli_decompress_sync_capped(data: &[u8], max_output: usize) -> Result<Vec<u8>> {
    let dec = brotli::Decompressor::new(data, 4096);
    read_capped(dec, max_output, "zlib.brotliDecompressSync")
}
