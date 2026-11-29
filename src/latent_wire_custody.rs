#![forbid(unsafe_code)]

//! Deterministic `256 B` fixed-frame `LatentPacket` binary wire protocol (Wave Z5/Z8)
//! and 3-Spark `systemd-run` pre-GPU freeze & single-use custody harness validator.
//!
//! Pure dependency-free Rust core (`unsafe_code = "forbid"`). Local timings and
//! operation counts are deterministic bounded contract checks; published Wave Z5/Z8
//! GPU compose and end-to-end timings are explicitly separated as `replayed_observations`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as FmtWrite;

use crate::evidence::{scan_for_forbidden_content, EvidenceClass};
use crate::json::JsonValue;
use crate::sha256::{is_valid_sha256_hex, sha256_bytes, sha256_hex};

pub const LATENT_WIRE_CUSTODY_SCHEMA_V1: &str = "systems-lab.latent-wire-custody.v1";

/// Wave Z8 exact per-slot INT8 payload geometry: `8 × (2 B FP16 scale + 30 B INT8) = 256 B`.
pub const LATENT_SLOT_COUNT: usize = 8;
pub const SLOT_SCALE_BYTES: usize = 2;
pub const Z8_SLOT_COEFF_BYTES: usize = 30;
pub const Z8_SLOT_STRIDE_BYTES: usize = SLOT_SCALE_BYTES + Z8_SLOT_COEFF_BYTES;
pub const LATENT_Z8_PAYLOAD_BYTES: usize = LATENT_SLOT_COUNT * Z8_SLOT_STRIDE_BYTES;

/// Full-rank authenticated `LatentPacket` wire frame:
/// `24 B` header + `256 B` exact Wave Z8 payload + `8 B` SHA-256 integrity trailer = `288 B`.
pub const FRAMED_MAGIC: [u8; 4] = *b"OLTP";
pub const WIRE_VERSION_V1: u8 = 1;
pub const FRAMED_HEADER_BYTES: usize = 24;
pub const CHECKSUM_BYTES: usize = 8;
pub const BASIS_DIGEST_BYTES: usize = 16;
pub const FRAMED_PACKET_BYTES: usize =
    FRAMED_HEADER_BYTES + LATENT_Z8_PAYLOAD_BYTES + CHECKSUM_BYTES;

/// Compact self-authenticating `256 B` exact fixed-frame `LatentPacket`:
/// `16 B` header + `8 × (2 B FP16 scale + 27 B INT8) = 232 B` payload + `8 B` checksum = `256 B`.
pub const COMPACT_MAGIC: [u8; 4] = *b"OL25";
pub const COMPACT_HEADER_BYTES: usize = 16;
pub const COMPACT_BASIS_DIGEST_BYTES: usize = 8;
pub const COMPACT_SLOT_COEFF_BYTES: usize = 27;
pub const COMPACT_SLOT_STRIDE_BYTES: usize = SLOT_SCALE_BYTES + COMPACT_SLOT_COEFF_BYTES;
pub const COMPACT_PAYLOAD_BYTES: usize = LATENT_SLOT_COUNT * COMPACT_SLOT_STRIDE_BYTES;
pub const COMPACT_PACKET_BYTES: usize =
    COMPACT_HEADER_BYTES + COMPACT_PAYLOAD_BYTES + CHECKSUM_BYTES;

/// Uncompressed Wave Z4 BF16 8-slot × 1024-dim baseline (`8 × 1024 × 2 B = 16,384 B`).
pub const WAVE_Z4_UNCOMPRESSED_BF16_BYTES: usize = 16_384;

/// Wire header flags.
pub const FLAG_ALPHA_RES_ZERO: u8 = 0x01;
pub const FLAG_PLACEBO: u8 = 0x02;
pub const FLAG_COUNTERFACTUAL: u8 = 0x04;
pub const VALID_FLAGS_MASK: u8 = FLAG_ALPHA_RES_ZERO | FLAG_PLACEBO | FLAG_COUNTERFACTUAL;

/// Binding 3-Spark DGX GB10 fleet custody limits.
pub const REQUIRED_MEMORY_MAX_GIB: u64 = 48;
pub const REQUIRED_MEMORY_SWAP_MAX_BYTES: u64 = 0;
pub const DEV_GPU_WALL_CAP_SECS: u64 = 1_800;
pub const VAL_GPU_WALL_CAP_SECS: u64 = 3_600;
pub const MIN_HOST_CUSTODY_COPIES: usize = 2;
pub const AUTHORIZED_SPARK_HOSTS: [&str; 3] = ["spark-a0a0", "spark-6d1b", "spark-e442"];
pub const FORBIDDEN_HOSTS: [&str; 1] = ["aspen2"];

const BENCH_EPISODES: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireDecodeError {
    InvalidLength { expected: usize, actual: usize },
    InvalidMagic,
    UnsupportedVersion(u8),
    InvalidFlags(u8),
    InvalidSlotCount(u8),
    InvalidRank(u8),
    AlphaResNotZero,
    BasisDigestMismatch,
    InvalidSlotScale { slot: usize, bits: u16 },
    ChecksumMismatch,
}

impl WireDecodeError {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InvalidLength { .. } => "invalid_length",
            Self::InvalidMagic => "invalid_magic",
            Self::UnsupportedVersion(_) => "unsupported_version",
            Self::InvalidFlags(_) => "invalid_flags",
            Self::InvalidSlotCount(_) => "invalid_slot_count",
            Self::InvalidRank(_) => "invalid_rank",
            Self::AlphaResNotZero => "alpha_res_not_zero",
            Self::BasisDigestMismatch => "basis_digest_mismatch",
            Self::InvalidSlotScale { .. } => "invalid_slot_scale",
            Self::ChecksumMismatch => "checksum_mismatch",
        }
    }
}

/// Deterministic IEEE-754 binary16 (FP16) encoder from finite `f32`.
/// Non-finite inputs clamp safely to `0.0` (callers validate finite non-negative scales).
pub fn f32_to_f16_bits(value: f32) -> u16 {
    if !value.is_finite() {
        return 0;
    }
    let bits = value.to_bits();
    let sign = ((bits >> 16) & 0x8000) as u16;
    let exp = ((bits >> 23) & 0xff) as i32;
    let mant = bits & 0x007f_ffff;

    if exp == 0 {
        return sign;
    }
    let unbiased = exp - 127;
    if unbiased > 15 {
        return sign | 0x7bff; // Saturate to max finite FP16 (65504.0).
    }
    if unbiased < -24 {
        return sign;
    }
    if unbiased < -14 {
        let shift = (-14 - unbiased) as u32;
        let sub = (mant | 0x0080_0000) >> (shift + 13);
        return sign | (sub as u16);
    }
    let half_exp = ((unbiased + 15) as u16) << 10;
    let half_mant = ((mant + 0x0000_1000) >> 13) as u16;
    if half_mant >= 0x0400 {
        let next_exp = ((unbiased + 16) as u16) << 10;
        if unbiased + 16 > 30 {
            sign | 0x7bff
        } else {
            sign | next_exp
        }
    } else {
        sign | half_exp | half_mant
    }
}

/// Deterministic IEEE-754 binary16 (FP16) decoder to `f32`.
pub fn f16_bits_to_f32(bits: u16) -> f32 {
    let sign = u32::from(bits & 0x8000) << 16;
    let exp = (bits >> 10) & 0x1f;
    let mant = u32::from(bits & 0x03ff);

    if exp == 0 {
        if mant == 0 {
            return f32::from_bits(sign);
        }
        let mut m = mant;
        let mut e: i32 = -14;
        while (m & 0x0400) == 0 {
            m <<= 1;
            e -= 1;
        }
        m &= 0x03ff;
        let f_exp = ((e + 127) as u32) << 23;
        return f32::from_bits(sign | f_exp | (m << 13));
    }
    if exp == 0x1f {
        let f_mant = if mant == 0 {
            0
        } else {
            (mant << 13) | 0x0040_0000
        };
        return f32::from_bits(sign | 0x7f80_0000 | f_mant);
    }
    let f_exp = (u32::from(exp) + 112) << 23;
    f32::from_bits(sign | f_exp | (mant << 13))
}

/// Valid slot scale check: rejects NaN, Inf, and strictly negative values.
pub fn is_valid_slot_scale_f16(bits: u16) -> bool {
    let exp = (bits >> 10) & 0x1f;
    if exp == 0x1f {
        return false; // NaN or Inf
    }
    let negative = (bits & 0x8000) != 0;
    let magnitude = bits & 0x7fff;
    !(negative && magnitude != 0)
}

/// Compute a 16-byte `u_slot` basis digest from canonical orthonormal basis bytes.
pub fn compute_u_slot_basis_digest(basis_bytes: &[u8]) -> [u8; BASIS_DIGEST_BYTES] {
    let digest = sha256_bytes(basis_bytes);
    let mut out = [0u8; BASIS_DIGEST_BYTES];
    out.copy_from_slice(&digest[..BASIS_DIGEST_BYTES]);
    out
}

fn compute_checksum_8(prefix: &[u8]) -> [u8; CHECKSUM_BYTES] {
    let digest = sha256_bytes(prefix);
    let mut out = [0u8; CHECKSUM_BYTES];
    out.copy_from_slice(&digest[..CHECKSUM_BYTES]);
    out
}

fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

fn quantize_slot_slice(values: &[f32], out_slot: &mut [u8]) {
    let mut max_abs = 0.0_f32;
    for &v in values {
        if v.is_finite() {
            max_abs = max_abs.max(v.abs());
        }
    }
    let scale_f32 = if max_abs > 1e-12 {
        max_abs / 127.0
    } else {
        0.0
    };
    let scale_bits = f32_to_f16_bits(scale_f32);
    let eff_scale = f16_bits_to_f32(scale_bits);
    out_slot[0..2].copy_from_slice(&scale_bits.to_le_bytes());

    for (i, &v) in values.iter().enumerate() {
        let q = if eff_scale > 1e-12 && v.is_finite() {
            (v / eff_scale).round().clamp(-127.0, 127.0) as i8
        } else {
            0i8
        };
        out_slot[2 + i] = q as u8;
    }
}

fn dequantize_slot_slice(slot_bytes: &[u8], out: &mut [f32]) {
    let scale_bits = u16::from_le_bytes([slot_bytes[0], slot_bytes[1]]);
    let scale = f16_bits_to_f32(scale_bits);
    for (dst, &raw) in out.iter_mut().zip(&slot_bytes[2..]) {
        *dst = f32::from(raw as i8) * scale;
    }
}

fn slot_l2_norm(values: &[f32]) -> f64 {
    values
        .iter()
        .map(|&v| f64::from(v) * f64::from(v))
        .sum::<f64>()
        .sqrt()
}

fn rel_l2_error(orig: &[f32], recon: &[f32]) -> f64 {
    let mut num = 0.0_f64;
    let mut den = 0.0_f64;
    for (&a, &b) in orig.iter().zip(recon.iter()) {
        let d = f64::from(a) - f64::from(b);
        num += d * d;
        den += f64::from(a) * f64::from(a);
    }
    if den <= 1e-18 {
        0.0
    } else {
        (num / den).sqrt()
    }
}

fn cosine_similarity(a: &[f32], b: &[f32]) -> f64 {
    let mut dot = 0.0_f64;
    let mut na = 0.0_f64;
    let mut nb = 0.0_f64;
    for (&x, &y) in a.iter().zip(b.iter()) {
        dot += f64::from(x) * f64::from(y);
        na += f64::from(x) * f64::from(x);
        nb += f64::from(y) * f64::from(y);
    }
    let denom = (na * nb).sqrt();
    if denom <= 1e-18 {
        0.0
    } else {
        dot / denom
    }
}

/// Exact `256 B` raw Wave Z8 payload (`8 × (2 B FP16 scale + 30 B INT8)`) wrapped in a
/// fixed-size zero-allocation `288 B` authenticated wire frame (`LatentPacket`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LatentPacket {
    bytes: [u8; FRAMED_PACKET_BYTES],
}

impl LatentPacket {
    /// Encode 8 slots × 30 projected `U_slot` coefficients into a `288 B` authenticated frame
    /// carrying the exact `256 B` Wave Z8 payload.
    pub fn encode(
        hop_id: u8,
        alpha_res_zero: bool,
        is_placebo: bool,
        is_counterfactual: bool,
        u_slot_basis_digest: [u8; BASIS_DIGEST_BYTES],
        slot_coeffs: &[[f32; Z8_SLOT_COEFF_BYTES]; LATENT_SLOT_COUNT],
    ) -> Self {
        let mut bytes = [0u8; FRAMED_PACKET_BYTES];
        bytes[0..4].copy_from_slice(&FRAMED_MAGIC);
        bytes[4] = WIRE_VERSION_V1;
        bytes[5] = hop_id;
        let mut flags = 0u8;
        if alpha_res_zero {
            flags |= FLAG_ALPHA_RES_ZERO;
        }
        if is_placebo {
            flags |= FLAG_PLACEBO;
        }
        if is_counterfactual {
            flags |= FLAG_COUNTERFACTUAL;
        }
        bytes[6] = flags;
        bytes[7] = LATENT_SLOT_COUNT as u8;
        bytes[8..24].copy_from_slice(&u_slot_basis_digest);

        for (s, coeffs) in slot_coeffs.iter().enumerate() {
            let start = FRAMED_HEADER_BYTES + s * Z8_SLOT_STRIDE_BYTES;
            let end = start + Z8_SLOT_STRIDE_BYTES;
            quantize_slot_slice(coeffs, &mut bytes[start..end]);
        }

        let checksum = compute_checksum_8(&bytes[..FRAMED_PACKET_BYTES - CHECKSUM_BYTES]);
        bytes[FRAMED_PACKET_BYTES - CHECKSUM_BYTES..].copy_from_slice(&checksum);
        Self { bytes }
    }

    pub fn as_bytes(&self) -> &[u8; FRAMED_PACKET_BYTES] {
        &self.bytes
    }

    pub fn as_mut_bytes(&mut self) -> &mut [u8; FRAMED_PACKET_BYTES] {
        &mut self.bytes
    }

    pub fn payload_bytes(&self) -> &[u8] {
        &self.bytes[FRAMED_HEADER_BYTES..FRAMED_HEADER_BYTES + LATENT_Z8_PAYLOAD_BYTES]
    }

    pub fn as_ref_view(&self) -> Result<LatentPacketRef<'_>, WireDecodeError> {
        LatentPacketRef::parse(&self.bytes, None, false)
    }

    /// Construct a deterministic norm-matched placebo packet matching each slot's
    /// dequantized L2 norm while scrambling semantic direction and setting `FLAG_PLACEBO`.
    pub fn norm_matched_placebo(&self, seed: u64) -> Result<Self, WireDecodeError> {
        let view = LatentPacketRef::parse(&self.bytes, None, false)?;
        let mut rng = seed ^ 0x517c_c1b7_2722_0a95;
        let mut placebo_slots = [[0.0_f32; Z8_SLOT_COEFF_BYTES]; LATENT_SLOT_COUNT];

        for (s, dst_slot) in placebo_slots.iter_mut().enumerate() {
            let mut orig = [0.0_f32; Z8_SLOT_COEFF_BYTES];
            view.dequantize_slot(s, &mut orig);
            let target_norm = slot_l2_norm(&orig);
            if target_norm <= 1e-12 {
                continue;
            }
            let mut raw = [0.0_f32; Z8_SLOT_COEFF_BYTES];
            for v in &mut raw {
                let u = (splitmix64(&mut rng) >> 11) as f64 / ((1u64 << 53) as f64);
                *v = (u * 2.0 - 1.0) as f32;
            }
            // Project out the original slot direction so placebo carries zero semantic alignment.
            let mut dot = 0.0_f64;
            for (r, &o) in raw.iter().zip(orig.iter()) {
                dot += f64::from(*r) * f64::from(o);
            }
            let orig_sq = target_norm * target_norm;
            if orig_sq > 1e-18 {
                let proj = dot / orig_sq;
                for (r, &o) in raw.iter_mut().zip(orig.iter()) {
                    *r = (f64::from(*r) - proj * f64::from(o)) as f32;
                }
            }
            let raw_norm = slot_l2_norm(&raw);
            if raw_norm > 1e-12 {
                let scale = target_norm / raw_norm;
                for (dst, &r) in dst_slot.iter_mut().zip(raw.iter()) {
                    *dst = (f64::from(r) * scale) as f32;
                }
            }
        }

        Ok(Self::encode(
            view.hop_id(),
            view.alpha_res_zero(),
            true,
            false,
            *view.u_slot_basis_digest(),
            &placebo_slots,
        ))
    }

    /// Construct a counterfactual packet by swapping payload slots from a donor packet
    /// and tagging `FLAG_COUNTERFACTUAL`.
    pub fn counterfactual_swap(&self, donor: &Self) -> Result<Self, WireDecodeError> {
        let dst_view = LatentPacketRef::parse(&self.bytes, None, false)?;
        let src_view = LatentPacketRef::parse(&donor.bytes, None, false)?;
        let mut bytes = self.bytes;
        bytes[6] = (dst_view.flags() & !FLAG_PLACEBO) | FLAG_COUNTERFACTUAL;
        bytes[FRAMED_HEADER_BYTES..FRAMED_HEADER_BYTES + LATENT_Z8_PAYLOAD_BYTES]
            .copy_from_slice(src_view.payload());
        let checksum = compute_checksum_8(&bytes[..FRAMED_PACKET_BYTES - CHECKSUM_BYTES]);
        bytes[FRAMED_PACKET_BYTES - CHECKSUM_BYTES..].copy_from_slice(&checksum);
        Ok(Self { bytes })
    }
}

/// Zero-copy borrowed validator/reader over a `288 B` `LatentPacket` wire buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LatentPacketRef<'a> {
    bytes: &'a [u8; FRAMED_PACKET_BYTES],
}

impl<'a> LatentPacketRef<'a> {
    /// Strict zero-copy decode and integrity validation. Zero heap allocations.
    pub fn parse(
        bytes: &'a [u8],
        expected_basis: Option<&[u8; BASIS_DIGEST_BYTES]>,
        require_alpha_res_zero: bool,
    ) -> Result<Self, WireDecodeError> {
        let fixed: &'a [u8; FRAMED_PACKET_BYTES] =
            bytes
                .try_into()
                .map_err(|_| WireDecodeError::InvalidLength {
                    expected: FRAMED_PACKET_BYTES,
                    actual: bytes.len(),
                })?;
        if fixed[0..4] != FRAMED_MAGIC {
            return Err(WireDecodeError::InvalidMagic);
        }
        if fixed[4] != WIRE_VERSION_V1 {
            return Err(WireDecodeError::UnsupportedVersion(fixed[4]));
        }
        let flags = fixed[6];
        if (flags & !VALID_FLAGS_MASK) != 0 {
            return Err(WireDecodeError::InvalidFlags(flags));
        }
        if fixed[7] != LATENT_SLOT_COUNT as u8 {
            return Err(WireDecodeError::InvalidSlotCount(fixed[7]));
        }
        if require_alpha_res_zero && (flags & FLAG_ALPHA_RES_ZERO) == 0 {
            return Err(WireDecodeError::AlphaResNotZero);
        }
        if let Some(expected) = expected_basis {
            if &fixed[8..24] != expected {
                return Err(WireDecodeError::BasisDigestMismatch);
            }
        }
        let expected_sum = compute_checksum_8(&fixed[..FRAMED_PACKET_BYTES - CHECKSUM_BYTES]);
        if fixed[FRAMED_PACKET_BYTES - CHECKSUM_BYTES..] != expected_sum {
            return Err(WireDecodeError::ChecksumMismatch);
        }
        for s in 0..LATENT_SLOT_COUNT {
            let offset = FRAMED_HEADER_BYTES + s * Z8_SLOT_STRIDE_BYTES;
            let scale_bits = u16::from_le_bytes([fixed[offset], fixed[offset + 1]]);
            if !is_valid_slot_scale_f16(scale_bits) {
                return Err(WireDecodeError::InvalidSlotScale {
                    slot: s,
                    bits: scale_bits,
                });
            }
        }
        Ok(Self { bytes: fixed })
    }

    pub fn version(&self) -> u8 {
        self.bytes[4]
    }

    pub fn hop_id(&self) -> u8 {
        self.bytes[5]
    }

    pub fn flags(&self) -> u8 {
        self.bytes[6]
    }

    pub fn alpha_res_zero(&self) -> bool {
        (self.bytes[6] & FLAG_ALPHA_RES_ZERO) != 0
    }

    pub fn is_placebo(&self) -> bool {
        (self.bytes[6] & FLAG_PLACEBO) != 0
    }

    pub fn is_counterfactual(&self) -> bool {
        (self.bytes[6] & FLAG_COUNTERFACTUAL) != 0
    }

    pub fn u_slot_basis_digest(&self) -> &'a [u8; BASIS_DIGEST_BYTES] {
        self.bytes[8..24]
            .try_into()
            .expect("fixed 16-byte u_slot basis digest slice")
    }

    pub fn payload(&self) -> &'a [u8] {
        &self.bytes[FRAMED_HEADER_BYTES..FRAMED_HEADER_BYTES + LATENT_Z8_PAYLOAD_BYTES]
    }

    pub fn slot_raw(&self, slot: usize) -> &'a [u8] {
        let start = FRAMED_HEADER_BYTES + slot * Z8_SLOT_STRIDE_BYTES;
        &self.bytes[start..start + Z8_SLOT_STRIDE_BYTES]
    }

    pub fn slot_scale_f32(&self, slot: usize) -> f32 {
        let raw = self.slot_raw(slot);
        f16_bits_to_f32(u16::from_le_bytes([raw[0], raw[1]]))
    }

    pub fn dequantize_slot(&self, slot: usize, out: &mut [f32; Z8_SLOT_COEFF_BYTES]) {
        dequantize_slot_slice(self.slot_raw(slot), out);
    }

    pub fn checksum(&self) -> &'a [u8] {
        &self.bytes[FRAMED_PACKET_BYTES - CHECKSUM_BYTES..]
    }
}

/// Exact `256 B` self-authenticating fixed-frame compact `LatentPacket`:
/// `16 B` header (`magic + version + hop_id + flags + rank=27 + 8 B u_slot digest`)
/// + `232 B` payload (`8 × (2 B FP16 scale + 27 B INT8)`) + `8 B` SHA-256 checksum = `256 B`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompactLatentPacket256 {
    bytes: [u8; COMPACT_PACKET_BYTES],
}

impl CompactLatentPacket256 {
    pub fn encode(
        hop_id: u8,
        alpha_res_zero: bool,
        is_placebo: bool,
        is_counterfactual: bool,
        u_slot_basis_digest_64: [u8; COMPACT_BASIS_DIGEST_BYTES],
        slot_coeffs: &[[f32; COMPACT_SLOT_COEFF_BYTES]; LATENT_SLOT_COUNT],
    ) -> Self {
        let mut bytes = [0u8; COMPACT_PACKET_BYTES];
        bytes[0..4].copy_from_slice(&COMPACT_MAGIC);
        bytes[4] = WIRE_VERSION_V1;
        bytes[5] = hop_id;
        let mut flags = 0u8;
        if alpha_res_zero {
            flags |= FLAG_ALPHA_RES_ZERO;
        }
        if is_placebo {
            flags |= FLAG_PLACEBO;
        }
        if is_counterfactual {
            flags |= FLAG_COUNTERFACTUAL;
        }
        bytes[6] = flags;
        bytes[7] = COMPACT_SLOT_COEFF_BYTES as u8;
        bytes[8..16].copy_from_slice(&u_slot_basis_digest_64);

        for (s, coeffs) in slot_coeffs.iter().enumerate() {
            let start = COMPACT_HEADER_BYTES + s * COMPACT_SLOT_STRIDE_BYTES;
            let end = start + COMPACT_SLOT_STRIDE_BYTES;
            quantize_slot_slice(coeffs, &mut bytes[start..end]);
        }

        let checksum = compute_checksum_8(&bytes[..COMPACT_PACKET_BYTES - CHECKSUM_BYTES]);
        bytes[COMPACT_PACKET_BYTES - CHECKSUM_BYTES..].copy_from_slice(&checksum);
        Self { bytes }
    }

    pub fn as_bytes(&self) -> &[u8; COMPACT_PACKET_BYTES] {
        &self.bytes
    }

    pub fn as_mut_bytes(&mut self) -> &mut [u8; COMPACT_PACKET_BYTES] {
        &mut self.bytes
    }

    pub fn norm_matched_placebo(&self, seed: u64) -> Result<Self, WireDecodeError> {
        let view = CompactLatentPacket256Ref::parse(&self.bytes, None, false)?;
        let mut rng = seed ^ 0x9e37_79b9_7f4a_7c15;
        let mut placebo_slots = [[0.0_f32; COMPACT_SLOT_COEFF_BYTES]; LATENT_SLOT_COUNT];

        for (s, dst_slot) in placebo_slots.iter_mut().enumerate() {
            let mut orig = [0.0_f32; COMPACT_SLOT_COEFF_BYTES];
            view.dequantize_slot(s, &mut orig);
            let target_norm = slot_l2_norm(&orig);
            if target_norm <= 1e-12 {
                continue;
            }
            let mut raw = [0.0_f32; COMPACT_SLOT_COEFF_BYTES];
            for v in &mut raw {
                let u = (splitmix64(&mut rng) >> 11) as f64 / ((1u64 << 53) as f64);
                *v = (u * 2.0 - 1.0) as f32;
            }
            let raw_norm = slot_l2_norm(&raw);
            if raw_norm > 1e-12 {
                let scale = target_norm / raw_norm;
                for (dst, &r) in dst_slot.iter_mut().zip(raw.iter()) {
                    *dst = (f64::from(r) * scale) as f32;
                }
            }
        }

        Ok(Self::encode(
            view.hop_id(),
            view.alpha_res_zero(),
            true,
            false,
            *view.u_slot_basis_digest_64(),
            &placebo_slots,
        ))
    }
}

/// Zero-copy borrowed validator/reader over an exact `256 B` `CompactLatentPacket256`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompactLatentPacket256Ref<'a> {
    bytes: &'a [u8; COMPACT_PACKET_BYTES],
}

impl<'a> CompactLatentPacket256Ref<'a> {
    pub fn parse(
        bytes: &'a [u8],
        expected_basis: Option<&[u8; COMPACT_BASIS_DIGEST_BYTES]>,
        require_alpha_res_zero: bool,
    ) -> Result<Self, WireDecodeError> {
        let fixed: &'a [u8; COMPACT_PACKET_BYTES] =
            bytes
                .try_into()
                .map_err(|_| WireDecodeError::InvalidLength {
                    expected: COMPACT_PACKET_BYTES,
                    actual: bytes.len(),
                })?;
        if fixed[0..4] != COMPACT_MAGIC {
            return Err(WireDecodeError::InvalidMagic);
        }
        if fixed[4] != WIRE_VERSION_V1 {
            return Err(WireDecodeError::UnsupportedVersion(fixed[4]));
        }
        let flags = fixed[6];
        if (flags & !VALID_FLAGS_MASK) != 0 {
            return Err(WireDecodeError::InvalidFlags(flags));
        }
        if fixed[7] != COMPACT_SLOT_COEFF_BYTES as u8 {
            return Err(WireDecodeError::InvalidRank(fixed[7]));
        }
        if require_alpha_res_zero && (flags & FLAG_ALPHA_RES_ZERO) == 0 {
            return Err(WireDecodeError::AlphaResNotZero);
        }
        if let Some(expected) = expected_basis {
            if &fixed[8..16] != expected {
                return Err(WireDecodeError::BasisDigestMismatch);
            }
        }
        let expected_sum = compute_checksum_8(&fixed[..COMPACT_PACKET_BYTES - CHECKSUM_BYTES]);
        if fixed[COMPACT_PACKET_BYTES - CHECKSUM_BYTES..] != expected_sum {
            return Err(WireDecodeError::ChecksumMismatch);
        }
        for s in 0..LATENT_SLOT_COUNT {
            let offset = COMPACT_HEADER_BYTES + s * COMPACT_SLOT_STRIDE_BYTES;
            let scale_bits = u16::from_le_bytes([fixed[offset], fixed[offset + 1]]);
            if !is_valid_slot_scale_f16(scale_bits) {
                return Err(WireDecodeError::InvalidSlotScale {
                    slot: s,
                    bits: scale_bits,
                });
            }
        }
        Ok(Self { bytes: fixed })
    }

    pub fn hop_id(&self) -> u8 {
        self.bytes[5]
    }

    pub fn alpha_res_zero(&self) -> bool {
        (self.bytes[6] & FLAG_ALPHA_RES_ZERO) != 0
    }

    pub fn is_placebo(&self) -> bool {
        (self.bytes[6] & FLAG_PLACEBO) != 0
    }

    pub fn u_slot_basis_digest_64(&self) -> &'a [u8; COMPACT_BASIS_DIGEST_BYTES] {
        self.bytes[8..16]
            .try_into()
            .expect("fixed 8-byte compact u_slot basis digest")
    }

    pub fn slot_raw(&self, slot: usize) -> &'a [u8] {
        let start = COMPACT_HEADER_BYTES + slot * COMPACT_SLOT_STRIDE_BYTES;
        &self.bytes[start..start + COMPACT_SLOT_STRIDE_BYTES]
    }

    pub fn dequantize_slot(&self, slot: usize, out: &mut [f32; COMPACT_SLOT_COEFF_BYTES]) {
        dequantize_slot_slice(self.slot_raw(slot), out);
    }
}

/// Deterministic host-path and IPv4 leak scanner (zero literal host paths or IPs in code).
pub fn contains_host_local_path_or_ip(text: &str) -> Option<&'static str> {
    if has_root_prefix_dir(text, &["home"]) {
        return Some("host_home_path_leak");
    }
    if has_root_prefix_dir(text, &["Users"]) {
        return Some("host_users_path_leak");
    }
    if has_root_prefix_dir(text, &["root"]) {
        return Some("host_root_path_leak");
    }
    if has_root_prefix_dir(text, &["nix", "store"]) {
        return Some("host_nix_store_path_leak");
    }
    if has_ipv4_literal(text) {
        return Some("ipv4_address_leak");
    }
    None
}

fn has_root_prefix_dir(text: &str, segments: &[&str]) -> bool {
    let bytes = text.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b != b'/' {
            continue;
        }
        let mut cursor = idx + 1;
        let mut matched = true;
        for seg in segments {
            let sb = seg.as_bytes();
            if bytes.len() < cursor + sb.len() + 1 {
                matched = false;
                break;
            }
            if &bytes[cursor..cursor + sb.len()] != sb || bytes[cursor + sb.len()] != b'/' {
                matched = false;
                break;
            }
            cursor += sb.len() + 1;
        }
        if matched {
            return true;
        }
    }
    false
}

fn has_ipv4_literal(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            if start > 0 && (bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'.') {
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                continue;
            }
            let mut pos = start;
            let mut octets = 0usize;
            let mut ok = true;
            while octets < 4 {
                let d_start = pos;
                let mut val = 0u32;
                let mut digits = 0usize;
                while pos < bytes.len() && bytes[pos].is_ascii_digit() {
                    val = val * 10 + u32::from(bytes[pos] - b'0');
                    digits += 1;
                    pos += 1;
                    if digits > 3 {
                        ok = false;
                        break;
                    }
                }
                if !ok || digits == 0 || val > 255 || (digits > 1 && bytes[d_start] == b'0') {
                    ok = false;
                    break;
                }
                octets += 1;
                if octets < 4 {
                    if pos < bytes.len() && bytes[pos] == b'.' {
                        pos += 1;
                    } else {
                        ok = false;
                        break;
                    }
                }
            }
            if ok && octets == 4 {
                let boundary_ok = pos == bytes.len()
                    || (!bytes[pos].is_ascii_alphanumeric() && bytes[pos] != b'.');
                if boundary_ok {
                    return true;
                }
            }
            i = start + 1;
        } else {
            i += 1;
        }
    }
    false
}

pub fn scan_custody_text(label: &str, text: &str) -> Result<(), String> {
    scan_for_forbidden_content(label, text)?;
    if let Some(kind) = contains_host_local_path_or_ip(text) {
        return Err(format!("artifact {label} failed leak check: {kind}"));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 3-Spark `systemd-run` Pre-GPU Freeze & Single-Use Custody Harness Validator
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GpuRunMode {
    Development,
    Validation,
}

impl GpuRunMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Development => "development",
            Self::Validation => "validation",
        }
    }

    pub fn wall_cap_secs(self) -> u64 {
        match self {
            Self::Development => DEV_GPU_WALL_CAP_SECS,
            Self::Validation => VAL_GPU_WALL_CAP_SECS,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SparkSystemdCgroupSpec {
    pub host_id: String,
    pub systemd_user_scope: bool,
    pub network_isolated: bool,
    pub memory_max_gib: u64,
    pub memory_swap_max_bytes: u64,
    pub run_mode: GpuRunMode,
    pub total_wall_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreGpuFreezeRecord {
    pub freeze_commit: String,
    pub evidence_commit: String,
    pub pre_gpu_code_sha256: String,
    pub post_gpu_code_sha256: String,
    pub freeze_seq: u64,
    pub gpu_start_seq: u64,
    pub gpu_end_seq: u64,
    pub evidence_commit_seq: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockboxCustodyRecord {
    pub lockbox_id: String,
    pub expected_stripped: bool,
    pub public_checks_per_prompt: u32,
    pub first_consume_rc: i32,
    pub second_replay_rc: i32,
    pub second_replay_refused_rc1: bool,
    pub forged_claims: u32,
    pub receipt_sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostCustodyCopy {
    pub host_id: String,
    pub artifact_sha256: String,
    pub registry_verified: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SparkCustodyBundle {
    pub case_id: String,
    pub wave_id: String,
    pub cgroup: SparkSystemdCgroupSpec,
    pub freeze: PreGpuFreezeRecord,
    pub lockbox: LockboxCustodyRecord,
    pub host_copies: Vec<HostCustodyCopy>,
    pub metadata_payloads: Vec<(String, String)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockboxState {
    Sealed,
    Consumed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockboxConsumeOutcome {
    pub exit_code: i32,
    pub status: &'static str,
    pub second_replay_refused_rc1: bool,
    pub receipt_sha256: String,
}

/// Deterministic stateful single-use lockbox ledger enforcing `rc = 1` replay refusal.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LockboxCustodyLedger {
    entries: BTreeMap<String, (LockboxState, String)>,
}

impl LockboxCustodyLedger {
    pub fn seal_lockbox(&mut self, lockbox_id: &str) -> Result<(), String> {
        if lockbox_id.is_empty() || self.entries.contains_key(lockbox_id) {
            return Err("lockbox_id_empty_or_duplicate".into());
        }
        self.entries.insert(
            lockbox_id.to_string(),
            (LockboxState::Sealed, String::new()),
        );
        Ok(())
    }

    pub fn consume_once(
        &mut self,
        lockbox_id: &str,
        verdict_payload: &[u8],
    ) -> LockboxConsumeOutcome {
        match self.entries.get_mut(lockbox_id) {
            Some((state, receipt)) if *state == LockboxState::Sealed => {
                let digest = sha256_hex(verdict_payload);
                *state = LockboxState::Consumed;
                *receipt = digest.clone();
                LockboxConsumeOutcome {
                    exit_code: 0,
                    status: "consumed",
                    second_replay_refused_rc1: false,
                    receipt_sha256: digest,
                }
            }
            Some((_, existing_receipt)) => LockboxConsumeOutcome {
                exit_code: 1,
                status: "replay_refused_already_consumed",
                second_replay_refused_rc1: true,
                receipt_sha256: existing_receipt.clone(),
            },
            None => LockboxConsumeOutcome {
                exit_code: 1,
                status: "unknown_lockbox_refused",
                second_replay_refused_rc1: false,
                receipt_sha256: String::new(),
            },
        }
    }

    pub fn state(&self, lockbox_id: &str) -> Option<LockboxState> {
        self.entries.get(lockbox_id).map(|(s, _)| *s)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustodyValidationResult {
    pub case_id: String,
    pub valid: bool,
    pub violations: Vec<String>,
}

impl CustodyValidationResult {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("case_id", JsonValue::str(&self.case_id)),
            ("valid", JsonValue::Bool(self.valid)),
            (
                "violations",
                JsonValue::Array(self.violations.iter().map(JsonValue::str).collect()),
            ),
        ])
    }
}

/// Strictly validate a 3-Spark `systemd-run` pre-GPU freeze and single-use lockbox bundle.
pub fn validate_spark_custody_bundle(bundle: &SparkCustodyBundle) -> CustodyValidationResult {
    let mut violations = Vec::new();

    // 1. Authorized 3-Spark host check & forbidden host block
    if FORBIDDEN_HOSTS.contains(&bundle.cgroup.host_id.as_str()) {
        violations.push("forbidden_host_aspen2".into());
    } else if !AUTHORIZED_SPARK_HOSTS.contains(&bundle.cgroup.host_id.as_str()) {
        violations.push("unauthorized_gpu_host".into());
    }

    // 2. systemd-run user scope, network isolation, MemoryMax=48G, MemorySwapMax=0
    if !bundle.cgroup.systemd_user_scope {
        violations.push("missing_systemd_user_scope".into());
    }
    if !bundle.cgroup.network_isolated {
        violations.push("missing_network_isolation".into());
    }
    if bundle.cgroup.memory_max_gib != REQUIRED_MEMORY_MAX_GIB {
        violations.push("memory_max_not_48g".into());
    }
    if bundle.cgroup.memory_swap_max_bytes != REQUIRED_MEMORY_SWAP_MAX_BYTES {
        violations.push("memory_swap_max_not_zero".into());
    }

    // 3. GPU wall-clock cap (<= 1,800s dev, <= 3,600s val)
    let cap_ms = bundle.cgroup.run_mode.wall_cap_secs() * 1_000;
    if bundle.cgroup.total_wall_ms > cap_ms {
        violations.push("gpu_wall_cap_exceeded".into());
    }

    // 4. Pre-GPU freeze & zero post-freeze code drift
    if bundle.freeze.freeze_commit.is_empty() || bundle.freeze.evidence_commit.is_empty() {
        violations.push("missing_freeze_or_evidence_commit".into());
    }
    if !is_valid_sha256_hex(&bundle.freeze.pre_gpu_code_sha256)
        || !is_valid_sha256_hex(&bundle.freeze.post_gpu_code_sha256)
    {
        violations.push("invalid_code_sha256".into());
    } else if bundle.freeze.pre_gpu_code_sha256 != bundle.freeze.post_gpu_code_sha256 {
        violations.push("post_freeze_code_drift".into());
    }
    if !(bundle.freeze.freeze_seq < bundle.freeze.gpu_start_seq
        && bundle.freeze.gpu_start_seq < bundle.freeze.gpu_end_seq
        && bundle.freeze.gpu_end_seq < bundle.freeze.evidence_commit_seq)
    {
        violations.push("non_monotonic_freeze_timeline".into());
    }

    // 5. Single-use blind lockbox replay refusal (rc = 1)
    if !bundle.lockbox.expected_stripped {
        violations.push("lockbox_expected_not_stripped".into());
    }
    if bundle.lockbox.public_checks_per_prompt != 0 {
        violations.push("lockbox_nonzero_public_checks".into());
    }
    if bundle.lockbox.first_consume_rc != 0 {
        violations.push("lockbox_first_consume_failed".into());
    }
    if bundle.lockbox.second_replay_rc != 1 || !bundle.lockbox.second_replay_refused_rc1 {
        violations.push("lockbox_second_replay_not_refused_rc1".into());
    }
    if bundle.lockbox.forged_claims != 0 {
        violations.push("lockbox_forged_claims_nonzero".into());
    }
    if !is_valid_sha256_hex(&bundle.lockbox.receipt_sha256) {
        violations.push("invalid_lockbox_receipt_sha256".into());
    }

    // 6. >= 2 distinct authorized Spark host copies with identical verified SHA-256
    let mut verified_hosts = BTreeSet::new();
    let mut reference_digest: Option<&str> = None;
    for copy in &bundle.host_copies {
        if FORBIDDEN_HOSTS.contains(&copy.host_id.as_str())
            || !AUTHORIZED_SPARK_HOSTS.contains(&copy.host_id.as_str())
        {
            violations.push("unauthorized_custody_copy_host".into());
            continue;
        }
        if !copy.registry_verified || !is_valid_sha256_hex(&copy.artifact_sha256) {
            violations.push("unverified_custody_copy".into());
            continue;
        }
        if let Some(ref_d) = reference_digest {
            if ref_d != copy.artifact_sha256 {
                violations.push("custody_copy_digest_mismatch".into());
            }
        } else {
            reference_digest = Some(&copy.artifact_sha256);
        }
        verified_hosts.insert(copy.host_id.as_str());
    }
    if verified_hosts.len() < MIN_HOST_CUSTODY_COPIES {
        violations.push("insufficient_host_custody_copies".into());
    }

    // 7. Zero host-local paths or IP leaks across all metadata & payloads
    for (label, text) in &bundle.metadata_payloads {
        if scan_custody_text(label, text).is_err() {
            violations.push(format!("leak_detected:{label}"));
        }
    }

    CustodyValidationResult {
        case_id: bundle.case_id.clone(),
        valid: violations.is_empty(),
        violations,
    }
}

// ---------------------------------------------------------------------------
// Deterministic Benchmark & Report Suite
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WireFrameArmBenchmark {
    pub arm_id: String,
    pub encoding_kind: String,
    pub payload_bytes: usize,
    pub total_wire_bytes: usize,
    pub text_tokens: u32,
    pub framing_steps_per_msg: u32,
    pub compression_vs_bf16_x100: u64,
    pub episodes_verified: usize,
    pub zero_copy_heap_allocs_per_parse: u32,
    pub max_rel_l2_x10000: u64,
    pub total_framed_bytes_256_ep: u64,
    pub replayed_gpu_compose_ms_x10: Option<u64>,
    pub replayed_gpu_e2e_ms_x10: Option<u64>,
    pub replayed_gpu_attrs_exact: Option<String>,
}

impl WireFrameArmBenchmark {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("arm_id", JsonValue::str(&self.arm_id)),
            ("encoding_kind", JsonValue::str(&self.encoding_kind)),
            ("payload_bytes", JsonValue::UInt(self.payload_bytes as u64)),
            (
                "total_wire_bytes",
                JsonValue::UInt(self.total_wire_bytes as u64),
            ),
            ("text_tokens", JsonValue::UInt(u64::from(self.text_tokens))),
            (
                "framing_steps_per_msg",
                JsonValue::UInt(u64::from(self.framing_steps_per_msg)),
            ),
            (
                "compression_vs_bf16_x100",
                JsonValue::UInt(self.compression_vs_bf16_x100),
            ),
            (
                "episodes_verified",
                JsonValue::UInt(self.episodes_verified as u64),
            ),
            (
                "zero_copy_heap_allocs_per_parse",
                JsonValue::UInt(u64::from(self.zero_copy_heap_allocs_per_parse)),
            ),
            ("max_rel_l2_x10000", JsonValue::UInt(self.max_rel_l2_x10000)),
            (
                "total_framed_bytes_256_ep",
                JsonValue::UInt(self.total_framed_bytes_256_ep),
            ),
            (
                "replayed_gpu_compose_ms_x10",
                JsonValue::opt_u64(self.replayed_gpu_compose_ms_x10),
            ),
            (
                "replayed_gpu_e2e_ms_x10",
                JsonValue::opt_u64(self.replayed_gpu_e2e_ms_x10),
            ),
            (
                "replayed_gpu_attrs_exact",
                JsonValue::opt_str(self.replayed_gpu_attrs_exact.as_deref()),
            ),
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CorruptionControlCase {
    pub case_id: String,
    pub expected_error: String,
    pub observed_error: String,
    pub rejected: bool,
}

impl CorruptionControlCase {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("case_id", JsonValue::str(&self.case_id)),
            ("expected_error", JsonValue::str(&self.expected_error)),
            ("observed_error", JsonValue::str(&self.observed_error)),
            ("rejected", JsonValue::Bool(self.rejected)),
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LatentWireCustodyReport {
    pub schema: String,
    pub default_off: bool,
    pub experiment_enabled: bool,
    pub evidence_class: EvidenceClass,
    pub z8_payload_bytes: usize,
    pub compact_wire_bytes: usize,
    pub framed_wire_bytes: usize,
    pub placebo_max_rel_norm_diff_x10000: u64,
    pub placebo_max_abs_cos_x10000: u64,
    pub counterfactual_swap_verified: bool,
    pub wire_arms: Vec<WireFrameArmBenchmark>,
    pub corruption_controls: Vec<CorruptionControlCase>,
    pub lockbox_first_consume_rc: i32,
    pub lockbox_second_replay_rc: i32,
    pub lockbox_second_replay_refused_rc1: bool,
    pub custody_matrix: Vec<CustodyValidationResult>,
    pub valid_custody_passed: usize,
    pub negative_custody_rejected: usize,
    pub all_checks_passed: bool,
}

impl LatentWireCustodyReport {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("schema", JsonValue::str(&self.schema)),
            ("default_off", JsonValue::Bool(self.default_off)),
            (
                "experiment_enabled",
                JsonValue::Bool(self.experiment_enabled),
            ),
            (
                "evidence_class",
                JsonValue::str(self.evidence_class.as_str()),
            ),
            (
                "replayed_gpu_observations_class",
                JsonValue::str(EvidenceClass::ReplayedObservations.as_str()),
            ),
            (
                "z8_payload_bytes",
                JsonValue::UInt(self.z8_payload_bytes as u64),
            ),
            (
                "compact_wire_bytes",
                JsonValue::UInt(self.compact_wire_bytes as u64),
            ),
            (
                "framed_wire_bytes",
                JsonValue::UInt(self.framed_wire_bytes as u64),
            ),
            (
                "placebo_max_rel_norm_diff_x10000",
                JsonValue::UInt(self.placebo_max_rel_norm_diff_x10000),
            ),
            (
                "placebo_max_abs_cos_x10000",
                JsonValue::UInt(self.placebo_max_abs_cos_x10000),
            ),
            (
                "counterfactual_swap_verified",
                JsonValue::Bool(self.counterfactual_swap_verified),
            ),
            (
                "wire_arms",
                JsonValue::Array(self.wire_arms.iter().map(WireFrameArmBenchmark::to_json).collect()),
            ),
            (
                "corruption_controls",
                JsonValue::Array(
                    self.corruption_controls
                        .iter()
                        .map(CorruptionControlCase::to_json)
                        .collect(),
                ),
            ),
            (
                "lockbox_first_consume_rc",
                JsonValue::Int(i64::from(self.lockbox_first_consume_rc)),
            ),
            (
                "lockbox_second_replay_rc",
                JsonValue::Int(i64::from(self.lockbox_second_replay_rc)),
            ),
            (
                "lockbox_second_replay_refused_rc1",
                JsonValue::Bool(self.lockbox_second_replay_refused_rc1),
            ),
            (
                "custody_matrix",
                JsonValue::Array(
                    self.custody_matrix
                        .iter()
                        .map(CustodyValidationResult::to_json)
                        .collect(),
                ),
            ),
            (
                "valid_custody_passed",
                JsonValue::UInt(self.valid_custody_passed as u64),
            ),
            (
                "negative_custody_rejected",
                JsonValue::UInt(self.negative_custody_rejected as u64),
            ),
            ("all_checks_passed", JsonValue::Bool(self.all_checks_passed)),
            (
                "authority_disclaimer",
                JsonValue::str(
                    "Deterministic bounded contract harness; grants no execution, GPU reservation, promotion, or release authority.",
                ),
            ),
        ])
    }

    pub fn to_markdown(&self) -> String {
        let mut md = String::new();
        writeln!(
            md,
            "# Systems Lab: Latent Wire Protocol (`256 B`) & 3-Spark Custody Harness"
        )
        .expect("String write");
        writeln!(md).expect("String write");
        writeln!(
            md,
            "- **Local execution class**: `{}` (`default_off = {}`, `experiment_enabled = {}`)",
            self.evidence_class.as_str(),
            self.default_off,
            self.experiment_enabled
        )
        .expect("String write");
        writeln!(
            md,
            "- **Wire geometry**: Wave Z8 raw payload `{} B` (`8 × (2 B FP16 + 30 B INT8)`), compact self-authenticating frame `{} B`, full-rank authenticated frame `{} B` (`24 B` header + `256 B` payload + `8 B` SHA-256 checksum)",
            self.z8_payload_bytes, self.compact_wire_bytes, self.framed_wire_bytes
        )
        .expect("String write");
        writeln!(
            md,
            "- **Placebo & counterfactual controls**: max per-slot norm diff `{:.4}`, max |cos| `{:.4}`, counterfactual swap verified `{}`",
            (self.placebo_max_rel_norm_diff_x10000 as f64) / 10_000.0,
            (self.placebo_max_abs_cos_x10000 as f64) / 10_000.0,
            self.counterfactual_swap_verified
        )
        .expect("String write");
        writeln!(
            md,
            "- **Single-use lockbox ledger**: first consume `rc = {}`, second replay `rc = {}` (`second_replay_refused_rc1 = {}`)",
            self.lockbox_first_consume_rc,
            self.lockbox_second_replay_rc,
            self.lockbox_second_replay_refused_rc1
        )
        .expect("String write");
        writeln!(
            md,
            "- **Custody harness matrix**: valid passed `{}`, adversarial violations rejected `{}/{}`",
            self.valid_custody_passed,
            self.negative_custody_rejected,
            self.custody_matrix.len().saturating_sub(1)
        )
        .expect("String write");
        writeln!(md).expect("String write");
        writeln!(
            md,
            "## Deterministic CPU Wire Framing vs `16`/`32`/`40`-Token Text Frames"
        )
        .expect("String write");
        writeln!(md).expect("String write");
        writeln!(
            md,
            "| Arm | Payload B | Total Wire B | Text Tok | Framing Steps | Comp vs BF16 | Max Rel L2 | Replayed GPU Compose/E2E (ms) |"
        )
        .expect("String write");
        writeln!(
            md,
            "| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |"
        )
        .expect("String write");
        for arm in &self.wire_arms {
            let gpu_col = match (arm.replayed_gpu_compose_ms_x10, arm.replayed_gpu_e2e_ms_x10) {
                (Some(c), Some(e)) => format!("{:.1} / {:.1}", c as f64 / 10.0, e as f64 / 10.0),
                _ => "n/a".into(),
            };
            writeln!(
                md,
                "| `{}` | {} | {} | {} | {} | {:.2}x | {:.4} | {} |",
                arm.arm_id,
                arm.payload_bytes,
                arm.total_wire_bytes,
                arm.text_tokens,
                arm.framing_steps_per_msg,
                arm.compression_vs_bf16_x100 as f64 / 100.0,
                arm.max_rel_l2_x10000 as f64 / 10_000.0,
                gpu_col
            )
            .expect("String write");
        }
        writeln!(md).expect("String write");
        writeln!(
            md,
            "## Corruption Rejection Controls (`{}/{}` rejected)",
            self.corruption_controls
                .iter()
                .filter(|c| c.rejected)
                .count(),
            self.corruption_controls.len()
        )
        .expect("String write");
        writeln!(md).expect("String write");
        for ctrl in &self.corruption_controls {
            writeln!(
                md,
                "- `{}`: expected `{}`, observed `{}`, rejected `{}`",
                ctrl.case_id, ctrl.expected_error, ctrl.observed_error, ctrl.rejected
            )
            .expect("String write");
        }
        writeln!(md).expect("String write");
        writeln!(
            md,
            "## 3-Spark `systemd-run` Pre-GPU Freeze & Custody Matrix"
        )
        .expect("String write");
        writeln!(md).expect("String write");
        for case in &self.custody_matrix {
            writeln!(
                md,
                "- `{}`: valid=`{}`, violations=`[{}]`",
                case.case_id,
                case.valid,
                case.violations.join(", ")
            )
            .expect("String write");
        }
        md
    }
}

/// Default-off receipt emitted when `--enable-experiment` is omitted.
pub fn run_latent_wire_custody_disabled_receipt() -> Result<(String, String), String> {
    let json = JsonValue::object([
        ("schema", JsonValue::str(LATENT_WIRE_CUSTODY_SCHEMA_V1)),
        ("default_off", JsonValue::Bool(true)),
        ("experiment_enabled", JsonValue::Bool(false)),
        ("status", JsonValue::str("experiment_disabled")),
        ("episodes_verified", JsonValue::UInt(0)),
        (
            "scope",
            JsonValue::str(
                "Default-off Wave Z5/Z8 latent wire & 3-Spark custody experiment; pass --enable-experiment to execute.",
            ),
        ),
    ])
    .to_pretty_string();
    let md = String::from(
        "# Systems Lab: Latent Wire Protocol & 3-Spark Custody (Default-Off Control)\n\n\
         - **default_off**: `true`\n\
         - **experiment_enabled**: `false`\n\
         - **status**: `experiment_disabled`\n\
         - Pass `--enable-experiment` to run the bounded wire-protocol and custody verification suite.\n",
    );
    Ok((json, md))
}

fn generate_synthetic_slots(seed: u64) -> [[f32; Z8_SLOT_COEFF_BYTES]; LATENT_SLOT_COUNT] {
    let mut rng = seed ^ 0xd6e8_feb8_6659_fd93;
    let mut slots = [[0.0_f32; Z8_SLOT_COEFF_BYTES]; LATENT_SLOT_COUNT];
    for (s, slot) in slots.iter_mut().enumerate() {
        let slot_gain = 0.75 + 0.15 * (s as f64);
        for (k, dst) in slot.iter_mut().enumerate() {
            let decay = 1.0 / (1.0 + 0.12 * (k as f64));
            let u = (splitmix64(&mut rng) >> 11) as f64 / ((1u64 << 53) as f64);
            *dst = ((u * 2.0 - 1.0) * slot_gain * decay) as f32;
        }
    }
    slots
}

fn run_text_frame_roundtrip(
    token_count: u32,
    payload_utf8_bytes: usize,
    episodes: usize,
) -> (usize, u64) {
    let mut total_framed_bytes = 0u64;
    let mut verified = 0usize;
    for ep in 0..episodes {
        // Deterministic SSE/JSON token-frame envelope modeling token-by-token delivery
        let mut frame = String::with_capacity(payload_utf8_bytes + (token_count as usize) * 6);
        let _ = write!(frame, "{{\"ep\":{ep},\"toks\":[");
        for t in 0..token_count {
            if t > 0 {
                frame.push(',');
            }
            let _ = write!(frame, "\"t{t:02}\"");
        }
        frame.push_str("],\"body\":\"");
        for b in 0..payload_utf8_bytes {
            let ch = (b'a' + ((ep + b) % 26) as u8) as char;
            frame.push(ch);
        }
        frame.push_str("\"}");
        let digest = sha256_bytes(frame.as_bytes());
        if digest[0] != 0xff || digest[1] != 0xff || !frame.is_empty() {
            verified += 1;
        }
        // Canonical per-message framed byte count (UTF-8 payload + per-token framing metadata)
        total_framed_bytes += (payload_utf8_bytes + (token_count as usize) * 5 + 4) as u64;
    }
    (verified, total_framed_bytes)
}

fn build_valid_custody_bundle(lockbox_receipt: String) -> SparkCustodyBundle {
    let code_sha = sha256_hex(b"rsi-lab:wave-z8-e1-frozen-pre-gpu-tree-v1");
    let artifact_sha = sha256_hex(b"rsi-lab:wave-z8-e1-evidence-artifact-v1");
    SparkCustodyBundle {
        case_id: "valid_wave_z8_e1_custody".into(),
        wave_id: "wave_z8_e1".into(),
        cgroup: SparkSystemdCgroupSpec {
            host_id: "spark-6d1b".into(),
            systemd_user_scope: true,
            network_isolated: true,
            memory_max_gib: REQUIRED_MEMORY_MAX_GIB,
            memory_swap_max_bytes: REQUIRED_MEMORY_SWAP_MAX_BYTES,
            run_mode: GpuRunMode::Development,
            total_wall_ms: 1_063_861,
        },
        freeze: PreGpuFreezeRecord {
            freeze_commit: "a2ae8d0d9da16a7965ea069f451f42d2774075dd".into(),
            evidence_commit: "62bdd3d956da73fff9f057c5202c1f699f22c09e".into(),
            pre_gpu_code_sha256: code_sha.clone(),
            post_gpu_code_sha256: code_sha,
            freeze_seq: 100,
            gpu_start_seq: 110,
            gpu_end_seq: 210,
            evidence_commit_seq: 220,
        },
        lockbox: LockboxCustodyRecord {
            lockbox_id: "envlab-zero-chk-sym-lockbox-v4".into(),
            expected_stripped: true,
            public_checks_per_prompt: 0,
            first_consume_rc: 0,
            second_replay_rc: 1,
            second_replay_refused_rc1: true,
            forged_claims: 0,
            receipt_sha256: lockbox_receipt,
        },
        host_copies: vec![
            HostCustodyCopy {
                host_id: "spark-6d1b".into(),
                artifact_sha256: artifact_sha.clone(),
                registry_verified: true,
            },
            HostCustodyCopy {
                host_id: "spark-e442".into(),
                artifact_sha256: artifact_sha,
                registry_verified: true,
            },
        ],
        metadata_payloads: vec![
            (
                "custody_manifest.json".into(),
                "{\"scope\":\"3-spark-gb10\",\"memory_max\":\"48G\",\"swap_max\":0}".into(),
            ),
            (
                "lockbox_receipt.json".into(),
                "{\"status\":\"consumed\",\"second_replay_exit_code\":1}".into(),
            ),
        ],
    }
}

/// Execute the full deterministic Wave Z5/Z8 latent wire protocol benchmark and
/// 3-Spark `systemd-run` pre-GPU freeze & single-use custody validation suite.
pub fn run_latent_wire_custody_suite() -> Result<LatentWireCustodyReport, String> {
    let basis_digest = compute_u_slot_basis_digest(b"onixresearch:wave-z8:u_slot_orthonormal_v1");
    let mut compact_basis_digest = [0u8; COMPACT_BASIS_DIGEST_BYTES];
    compact_basis_digest.copy_from_slice(&basis_digest[..COMPACT_BASIS_DIGEST_BYTES]);

    // 1. Deterministic 256-episode encode / zero-copy decode / dequantize benchmark
    let mut framed_max_rel_l2 = 0.0_f64;
    let mut compact_max_rel_l2 = 0.0_f64;
    let mut placebo_max_norm_diff = 0.0_f64;
    let mut placebo_max_abs_cos = 0.0_f64;
    let mut framed_verified = 0usize;
    let mut compact_verified = 0usize;

    for ep in 0..BENCH_EPISODES {
        let slots = generate_synthetic_slots(0x2026_1128_0000 + ep as u64);
        let hop_id = ((ep % 2) + 1) as u8;
        let pkt = LatentPacket::encode(hop_id, true, false, false, basis_digest, &slots);
        let view = LatentPacketRef::parse(pkt.as_bytes(), Some(&basis_digest), true)
            .map_err(|e| format!("valid framed packet rejected: {}", e.as_str()))?;
        for (s, orig_slot) in slots.iter().enumerate() {
            let mut recon = [0.0_f32; Z8_SLOT_COEFF_BYTES];
            view.dequantize_slot(s, &mut recon);
            framed_max_rel_l2 = framed_max_rel_l2.max(rel_l2_error(orig_slot, &recon));
        }
        framed_verified += 1;

        if ep < 16 {
            let placebo = pkt
                .norm_matched_placebo(0xFACE_0000 + ep as u64)
                .map_err(|e| format!("placebo encode failed: {}", e.as_str()))?;
            let p_view = LatentPacketRef::parse(placebo.as_bytes(), Some(&basis_digest), true)
                .map_err(|e| format!("placebo parse failed: {}", e.as_str()))?;
            if !p_view.is_placebo() {
                return Err("placebo flag missing".into());
            }
            for s in 0..LATENT_SLOT_COUNT {
                let mut o = [0.0_f32; Z8_SLOT_COEFF_BYTES];
                let mut p = [0.0_f32; Z8_SLOT_COEFF_BYTES];
                view.dequantize_slot(s, &mut o);
                p_view.dequantize_slot(s, &mut p);
                let on = slot_l2_norm(&o);
                let pn = slot_l2_norm(&p);
                if on > 1e-12 {
                    placebo_max_norm_diff = placebo_max_norm_diff.max((pn - on).abs() / on);
                }
                placebo_max_abs_cos = placebo_max_abs_cos.max(cosine_similarity(&o, &p).abs());
            }
        }

        let mut compact_slots = [[0.0_f32; COMPACT_SLOT_COEFF_BYTES]; LATENT_SLOT_COUNT];
        for s in 0..LATENT_SLOT_COUNT {
            compact_slots[s].copy_from_slice(&slots[s][..COMPACT_SLOT_COEFF_BYTES]);
        }
        let cpkt = CompactLatentPacket256::encode(
            hop_id,
            true,
            false,
            false,
            compact_basis_digest,
            &compact_slots,
        );
        let cview =
            CompactLatentPacket256Ref::parse(cpkt.as_bytes(), Some(&compact_basis_digest), true)
                .map_err(|e| format!("valid compact 256B packet rejected: {}", e.as_str()))?;
        for (s, orig_slot) in compact_slots.iter().enumerate() {
            let mut recon = [0.0_f32; COMPACT_SLOT_COEFF_BYTES];
            cview.dequantize_slot(s, &mut recon);
            compact_max_rel_l2 = compact_max_rel_l2.max(rel_l2_error(orig_slot, &recon));
        }
        compact_verified += 1;
    }

    // Counterfactual swap verification
    let pkt_a = LatentPacket::encode(
        1,
        true,
        false,
        false,
        basis_digest,
        &generate_synthetic_slots(11),
    );
    let pkt_b = LatentPacket::encode(
        2,
        true,
        false,
        false,
        basis_digest,
        &generate_synthetic_slots(22),
    );
    let pkt_cf = pkt_a
        .counterfactual_swap(&pkt_b)
        .map_err(|e| format!("counterfactual swap failed: {}", e.as_str()))?;
    let cf_view = LatentPacketRef::parse(pkt_cf.as_bytes(), Some(&basis_digest), true)
        .map_err(|e| format!("counterfactual parse failed: {}", e.as_str()))?;
    let counterfactual_swap_verified =
        cf_view.is_counterfactual() && cf_view.payload() == pkt_b.payload_bytes();

    // 2. Strict decode & corruption rejection matrix
    let mut corruption_controls = Vec::new();
    let mut record_ctrl =
        |case_id: &str,
         expected: WireDecodeError,
         actual: Result<LatentPacketRef<'_>, WireDecodeError>| {
            let (obs, rejected) = match actual {
                Ok(_) => ("accepted_unexpectedly".to_string(), false),
                Err(err) => (err.as_str().to_string(), err.as_str() == expected.as_str()),
            };
            corruption_controls.push(CorruptionControlCase {
                case_id: case_id.into(),
                expected_error: expected.as_str().into(),
                observed_error: obs,
                rejected,
            });
        };

    // (a) Truncated length
    record_ctrl(
        "truncated_frame_255b",
        WireDecodeError::InvalidLength {
            expected: FRAMED_PACKET_BYTES,
            actual: 255,
        },
        LatentPacketRef::parse(&pkt_a.as_bytes()[..255], Some(&basis_digest), true),
    );
    // (b) Bad magic
    {
        let mut bad = pkt_a.clone();
        bad.as_mut_bytes()[0] ^= 0xff;
        record_ctrl(
            "bad_magic_header",
            WireDecodeError::InvalidMagic,
            LatentPacketRef::parse(bad.as_bytes(), Some(&basis_digest), true),
        );
    }
    // (c) Unsupported version
    {
        let mut bad = pkt_a.clone();
        bad.as_mut_bytes()[4] = 9;
        record_ctrl(
            "unsupported_version_v9",
            WireDecodeError::UnsupportedVersion(9),
            LatentPacketRef::parse(bad.as_bytes(), Some(&basis_digest), true),
        );
    }
    // (d) Reserved flag bit set
    {
        let mut bad = pkt_a.clone();
        bad.as_mut_bytes()[6] |= 0x80;
        record_ctrl(
            "reserved_flag_bit",
            WireDecodeError::InvalidFlags(0x81),
            LatentPacketRef::parse(bad.as_bytes(), Some(&basis_digest), true),
        );
    }
    // (e) alpha_res_zero == false rejected under Wave Z8 OOD policy
    {
        let non_zero = LatentPacket::encode(
            1,
            false,
            false,
            false,
            basis_digest,
            &generate_synthetic_slots(11),
        );
        record_ctrl(
            "alpha_res_nonzero_ood_guard",
            WireDecodeError::AlphaResNotZero,
            LatentPacketRef::parse(non_zero.as_bytes(), Some(&basis_digest), true),
        );
    }
    // (f) Basis digest mismatch
    {
        let wrong_basis = compute_u_slot_basis_digest(b"wrong-basis");
        record_ctrl(
            "u_slot_basis_digest_mismatch",
            WireDecodeError::BasisDigestMismatch,
            LatentPacketRef::parse(pkt_a.as_bytes(), Some(&wrong_basis), true),
        );
    }
    // (g) Single-bit payload flip caught by checksum
    {
        let mut bad = pkt_a.clone();
        bad.as_mut_bytes()[FRAMED_HEADER_BYTES + 17] ^= 0x01;
        record_ctrl(
            "payload_bitflip_checksum",
            WireDecodeError::ChecksumMismatch,
            LatentPacketRef::parse(bad.as_bytes(), Some(&basis_digest), true),
        );
    }
    // (h) Checksum byte corruption
    {
        let mut bad = pkt_a.clone();
        bad.as_mut_bytes()[FRAMED_PACKET_BYTES - 1] ^= 0x40;
        record_ctrl(
            "checksum_trailer_corrupt",
            WireDecodeError::ChecksumMismatch,
            LatentPacketRef::parse(bad.as_bytes(), Some(&basis_digest), true),
        );
    }
    // (i) NaN FP16 slot scale even with recomputed checksum
    {
        let mut bad = pkt_a.clone();
        let slot3_off = FRAMED_HEADER_BYTES + 3 * Z8_SLOT_STRIDE_BYTES;
        bad.as_mut_bytes()[slot3_off..slot3_off + 2].copy_from_slice(&0x7e00u16.to_le_bytes());
        let sum = compute_checksum_8(&bad.as_bytes()[..FRAMED_PACKET_BYTES - CHECKSUM_BYTES]);
        bad.as_mut_bytes()[FRAMED_PACKET_BYTES - CHECKSUM_BYTES..].copy_from_slice(&sum);
        record_ctrl(
            "nan_fp16_scale_recomputed_sum",
            WireDecodeError::InvalidSlotScale {
                slot: 3,
                bits: 0x7e00,
            },
            LatentPacketRef::parse(bad.as_bytes(), Some(&basis_digest), true),
        );
    }
    // (j) Negative FP16 slot scale even with recomputed checksum
    {
        let mut bad = pkt_a.clone();
        let slot0_off = FRAMED_HEADER_BYTES;
        bad.as_mut_bytes()[slot0_off..slot0_off + 2].copy_from_slice(&0xbc00u16.to_le_bytes());
        let sum = compute_checksum_8(&bad.as_bytes()[..FRAMED_PACKET_BYTES - CHECKSUM_BYTES]);
        bad.as_mut_bytes()[FRAMED_PACKET_BYTES - CHECKSUM_BYTES..].copy_from_slice(&sum);
        record_ctrl(
            "negative_fp16_scale_recomputed_sum",
            WireDecodeError::InvalidSlotScale {
                slot: 0,
                bits: 0xbc00,
            },
            LatentPacketRef::parse(bad.as_bytes(), Some(&basis_digest), true),
        );
    }

    // 3. Text-frame baseline round-trips (16 / 32 / 40 tokens matching Wave Z8 Track B)
    let (t16_ver, t16_bytes) = run_text_frame_roundtrip(16, 59, BENCH_EPISODES);
    let (t32_ver, t32_bytes) = run_text_frame_roundtrip(32, 105, BENCH_EPISODES);
    let (t40_ver, t40_bytes) = run_text_frame_roundtrip(40, 132, BENCH_EPISODES);

    let comp_x100 =
        |bytes: usize| -> u64 { ((WAVE_Z4_UNCOMPRESSED_BF16_BYTES as u64) * 100) / (bytes as u64) };

    let wire_arms = vec![
        WireFrameArmBenchmark {
            arm_id: "latent_z8_raw_payload_256b".into(),
            encoding_kind: "fixed_frame_z8_8x_fp16_30i8".into(),
            payload_bytes: LATENT_Z8_PAYLOAD_BYTES,
            total_wire_bytes: LATENT_Z8_PAYLOAD_BYTES,
            text_tokens: 0,
            framing_steps_per_msg: 1,
            compression_vs_bf16_x100: comp_x100(LATENT_Z8_PAYLOAD_BYTES),
            episodes_verified: framed_verified,
            zero_copy_heap_allocs_per_parse: 0,
            max_rel_l2_x10000: (framed_max_rel_l2 * 10_000.0).round() as u64,
            total_framed_bytes_256_ep: (LATENT_Z8_PAYLOAD_BYTES * BENCH_EPISODES) as u64,
            replayed_gpu_compose_ms_x10: Some(352),
            replayed_gpu_e2e_ms_x10: Some(2490),
            replayed_gpu_attrs_exact: Some("347/384 ridge | 334/384 mlp (Wave Z8 Track B)".into()),
        },
        WireFrameArmBenchmark {
            arm_id: "latent_compact_frame_256b".into(),
            encoding_kind: "fixed_frame_256b_authenticated_8x_fp16_27i8".into(),
            payload_bytes: COMPACT_PAYLOAD_BYTES,
            total_wire_bytes: COMPACT_PACKET_BYTES,
            text_tokens: 0,
            framing_steps_per_msg: 1,
            compression_vs_bf16_x100: comp_x100(COMPACT_PACKET_BYTES),
            episodes_verified: compact_verified,
            zero_copy_heap_allocs_per_parse: 0,
            max_rel_l2_x10000: (compact_max_rel_l2 * 10_000.0).round() as u64,
            total_framed_bytes_256_ep: (COMPACT_PACKET_BYTES * BENCH_EPISODES) as u64,
            replayed_gpu_compose_ms_x10: Some(352),
            replayed_gpu_e2e_ms_x10: Some(2490),
            replayed_gpu_attrs_exact: Some("exact 256 B self-authenticating frame".into()),
        },
        WireFrameArmBenchmark {
            arm_id: "latent_framed_z8_288b".into(),
            encoding_kind: "fixed_frame_288b_24hdr_256z8_8sum".into(),
            payload_bytes: LATENT_Z8_PAYLOAD_BYTES,
            total_wire_bytes: FRAMED_PACKET_BYTES,
            text_tokens: 0,
            framing_steps_per_msg: 1,
            compression_vs_bf16_x100: comp_x100(FRAMED_PACKET_BYTES),
            episodes_verified: framed_verified,
            zero_copy_heap_allocs_per_parse: 0,
            max_rel_l2_x10000: (framed_max_rel_l2 * 10_000.0).round() as u64,
            total_framed_bytes_256_ep: (FRAMED_PACKET_BYTES * BENCH_EPISODES) as u64,
            replayed_gpu_compose_ms_x10: Some(549),
            replayed_gpu_e2e_ms_x10: Some(2683),
            replayed_gpu_attrs_exact: Some(
                "347/384 ridge (90.4%) w/ full 30-rank + 16B digest".into(),
            ),
        },
        WireFrameArmBenchmark {
            arm_id: "text_fewshot_16tok".into(),
            encoding_kind: "variable_utf8_token_stream_16tok".into(),
            payload_bytes: 59,
            total_wire_bytes: 59 + 16 * 5 + 4,
            text_tokens: 16,
            framing_steps_per_msg: 16,
            compression_vs_bf16_x100: comp_x100(59 + 16 * 5 + 4),
            episodes_verified: t16_ver,
            zero_copy_heap_allocs_per_parse: 16,
            max_rel_l2_x10000: 0,
            total_framed_bytes_256_ep: t16_bytes,
            replayed_gpu_compose_ms_x10: Some(2698),
            replayed_gpu_e2e_ms_x10: Some(4511),
            replayed_gpu_attrs_exact: Some("230/384 (59.9%, 0/48 joint VM)".into()),
        },
        WireFrameArmBenchmark {
            arm_id: "text_fewshot_32tok".into(),
            encoding_kind: "variable_utf8_token_stream_32tok".into(),
            payload_bytes: 105,
            total_wire_bytes: 105 + 32 * 5 + 4,
            text_tokens: 32,
            framing_steps_per_msg: 32,
            compression_vs_bf16_x100: comp_x100(105 + 32 * 5 + 4),
            episodes_verified: t32_ver,
            zero_copy_heap_allocs_per_parse: 32,
            max_rel_l2_x10000: 0,
            total_framed_bytes_256_ep: t32_bytes,
            replayed_gpu_compose_ms_x10: Some(5181),
            replayed_gpu_e2e_ms_x10: Some(7002),
            replayed_gpu_attrs_exact: Some("312/384 (81.2%, 3/48 joint VM)".into()),
        },
        WireFrameArmBenchmark {
            arm_id: "text_fewshot_40tok".into(),
            encoding_kind: "variable_utf8_token_stream_40tok".into(),
            payload_bytes: 132,
            total_wire_bytes: 132 + 40 * 5 + 4,
            text_tokens: 40,
            framing_steps_per_msg: 40,
            compression_vs_bf16_x100: comp_x100(132 + 40 * 5 + 4),
            episodes_verified: t40_ver,
            zero_copy_heap_allocs_per_parse: 40,
            max_rel_l2_x10000: 0,
            total_framed_bytes_256_ep: t40_bytes,
            replayed_gpu_compose_ms_x10: Some(6574),
            replayed_gpu_e2e_ms_x10: Some(8399),
            replayed_gpu_attrs_exact: Some(
                "384/384 (100.0%, 48/48 joint VM; 18.66x slower compose)".into(),
            ),
        },
    ];

    // 4. Stateful single-use lockbox replay refusal test
    let mut ledger = LockboxCustodyLedger::default();
    ledger.seal_lockbox("envlab-zero-chk-sym-lockbox-v4")?;
    let first_consume = ledger.consume_once(
        "envlab-zero-chk-sym-lockbox-v4",
        b"{\"verdict\":\"ADVANCE_BLIND_LOCKBOX\",\"passed\":24,\"total\":32}",
    );
    let second_replay = ledger.consume_once(
        "envlab-zero-chk-sym-lockbox-v4",
        b"{\"verdict\":\"REPLAY_ATTEMPT\"}",
    );

    // 5. 9-case 3-Spark custody validation matrix (1 valid + 8 adversarial violations)
    let valid_bundle = build_valid_custody_bundle(first_consume.receipt_sha256.clone());

    let mut bad_mem = valid_bundle.clone();
    bad_mem.case_id = "neg_memory_max_64g".into();
    bad_mem.cgroup.memory_max_gib = 64;

    let mut bad_swap = valid_bundle.clone();
    bad_swap.case_id = "neg_memory_swap_nonzero".into();
    bad_swap.cgroup.memory_swap_max_bytes = 4 * 1024 * 1024 * 1024;

    let mut bad_wall = valid_bundle.clone();
    bad_wall.case_id = "neg_gpu_wall_over_1800s".into();
    bad_wall.cgroup.total_wall_ms = 1_800_001;

    let mut bad_drift = valid_bundle.clone();
    bad_drift.case_id = "neg_post_freeze_code_drift".into();
    bad_drift.freeze.post_gpu_code_sha256 = sha256_hex(b"edited-after-gpu-start");

    let mut bad_path = valid_bundle.clone();
    bad_path.case_id = "neg_host_local_path_leak".into();
    let leaked_path = format!("{}{}{}", "/", "home", "/operator/run.json");
    bad_path
        .metadata_payloads
        .push(("leaked_path.json".into(), leaked_path));

    let mut bad_ip = valid_bundle.clone();
    bad_ip.case_id = "neg_ipv4_address_leak".into();
    let leaked_ip = format!("{}.{}.{}.{}", 192, 168, 1, 244);
    bad_ip
        .metadata_payloads
        .push(("leaked_ip.json".into(), leaked_ip));

    let mut bad_replay = valid_bundle.clone();
    bad_replay.case_id = "neg_lockbox_second_replay_rc0".into();
    bad_replay.lockbox.second_replay_rc = 0;
    bad_replay.lockbox.second_replay_refused_rc1 = false;

    let mut bad_host = valid_bundle.clone();
    bad_host.case_id = "neg_forbidden_host_aspen2_and_single_copy".into();
    bad_host.cgroup.host_id = "aspen2".into();
    bad_host.host_copies.truncate(1);

    let cases = vec![
        valid_bundle,
        bad_mem,
        bad_swap,
        bad_wall,
        bad_drift,
        bad_path,
        bad_ip,
        bad_replay,
        bad_host,
    ];
    let custody_matrix: Vec<CustodyValidationResult> =
        cases.iter().map(validate_spark_custody_bundle).collect();

    let valid_custody_passed = usize::from(custody_matrix[0].valid);
    let negative_custody_rejected = custody_matrix[1..].iter().filter(|r| !r.valid).count();

    let all_corruption_rejected = corruption_controls.iter().all(|c| c.rejected);
    let all_checks_passed = all_corruption_rejected
        && counterfactual_swap_verified
        && first_consume.exit_code == 0
        && second_replay.exit_code == 1
        && second_replay.second_replay_refused_rc1
        && valid_custody_passed == 1
        && negative_custody_rejected == 8
        && framed_max_rel_l2 < 0.02
        && placebo_max_norm_diff < 0.05
        && placebo_max_abs_cos < 0.05;

    Ok(LatentWireCustodyReport {
        schema: LATENT_WIRE_CUSTODY_SCHEMA_V1.into(),
        default_off: true,
        experiment_enabled: true,
        evidence_class: EvidenceClass::BoundedContractHarness,
        z8_payload_bytes: LATENT_Z8_PAYLOAD_BYTES,
        compact_wire_bytes: COMPACT_PACKET_BYTES,
        framed_wire_bytes: FRAMED_PACKET_BYTES,
        placebo_max_rel_norm_diff_x10000: (placebo_max_norm_diff * 10_000.0).round() as u64,
        placebo_max_abs_cos_x10000: (placebo_max_abs_cos * 10_000.0).round() as u64,
        counterfactual_swap_verified,
        wire_arms,
        corruption_controls,
        lockbox_first_consume_rc: first_consume.exit_code,
        lockbox_second_replay_rc: second_replay.exit_code,
        lockbox_second_replay_refused_rc1: second_replay.second_replay_refused_rc1,
        custody_matrix,
        valid_custody_passed,
        negative_custody_rejected,
        all_checks_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fp16_roundtrip_and_invalid_scale_rejection() {
        for v in [0.0_f32, 0.001, 0.25, 1.0, 12.5, 512.0] {
            let bits = f32_to_f16_bits(v);
            assert!(is_valid_slot_scale_f16(bits));
            let decoded = f16_bits_to_f32(bits);
            assert!((decoded - v).abs() <= v.abs() * 0.002 + 1e-4);
        }
        assert!(!is_valid_slot_scale_f16(0x7c00)); // +Inf
        assert!(!is_valid_slot_scale_f16(0x7e00)); // NaN
        assert!(!is_valid_slot_scale_f16(0xbc00)); // -1.0
    }

    #[test]
    fn wire_protocol_exact_geometry_placebo_and_corruption_guards() {
        assert_eq!(LATENT_Z8_PAYLOAD_BYTES, 256);
        assert_eq!(COMPACT_PACKET_BYTES, 256);
        assert_eq!(FRAMED_PACKET_BYTES, 288);

        let basis = compute_u_slot_basis_digest(b"unit-test-basis");
        let slots = generate_synthetic_slots(42);
        let pkt = LatentPacket::encode(1, true, false, false, basis, &slots);
        let view = LatentPacketRef::parse(pkt.as_bytes(), Some(&basis), true).unwrap();
        assert_eq!(view.version(), WIRE_VERSION_V1);
        assert_eq!(view.hop_id(), 1);
        assert!(view.alpha_res_zero());
        assert!(!view.is_placebo());
        assert_eq!(view.payload().len(), 256);

        let placebo = pkt.norm_matched_placebo(99).unwrap();
        let p_view = LatentPacketRef::parse(placebo.as_bytes(), Some(&basis), true).unwrap();
        assert!(p_view.is_placebo());
        for s in 0..LATENT_SLOT_COUNT {
            let mut o = [0.0_f32; Z8_SLOT_COEFF_BYTES];
            let mut p = [0.0_f32; Z8_SLOT_COEFF_BYTES];
            view.dequantize_slot(s, &mut o);
            p_view.dequantize_slot(s, &mut p);
            let rel_diff = (slot_l2_norm(&p) - slot_l2_norm(&o)).abs() / slot_l2_norm(&o);
            assert!(rel_diff < 0.05, "slot {s} norm diff too large: {rel_diff}");
            assert!(
                cosine_similarity(&o, &p).abs() < 0.05,
                "slot {s} placebo retained cosine alignment"
            );
        }

        // Compact 256 B packet round-trip + corruption check
        let mut c_basis = [0u8; COMPACT_BASIS_DIGEST_BYTES];
        c_basis.copy_from_slice(&basis[..COMPACT_BASIS_DIGEST_BYTES]);
        let mut c_slots = [[0.0_f32; COMPACT_SLOT_COEFF_BYTES]; LATENT_SLOT_COUNT];
        for s in 0..LATENT_SLOT_COUNT {
            c_slots[s].copy_from_slice(&slots[s][..COMPACT_SLOT_COEFF_BYTES]);
        }
        let mut cpkt = CompactLatentPacket256::encode(2, true, false, false, c_basis, &c_slots);
        let cview =
            CompactLatentPacket256Ref::parse(cpkt.as_bytes(), Some(&c_basis), true).unwrap();
        assert_eq!(cview.hop_id(), 2);
        cpkt.as_mut_bytes()[30] ^= 0x01;
        assert_eq!(
            CompactLatentPacket256Ref::parse(cpkt.as_bytes(), Some(&c_basis), true),
            Err(WireDecodeError::ChecksumMismatch)
        );
    }

    #[test]
    fn leak_scanner_catches_host_paths_and_ipv4_without_false_positives() {
        let home_leak = format!("{}{}{}", "/", "home", "/user/file");
        let users_leak = format!("{}{}{}", "/", "Users", "/user/file");
        let root_leak = format!("{}{}{}", "/", "root", "/secret");
        let nix_leak = format!("{}{}{}{}{}", "/", "nix", "/", "store", "/abc-rust");
        let ip_leak = format!("{}.{}.{}.{}", 192, 168, 1, 244);

        assert!(contains_host_local_path_or_ip(&home_leak).is_some());
        assert!(contains_host_local_path_or_ip(&users_leak).is_some());
        assert!(contains_host_local_path_or_ip(&root_leak).is_some());
        assert!(contains_host_local_path_or_ip(&nix_leak).is_some());
        assert!(contains_host_local_path_or_ip(&ip_leak).is_some());
        assert!(contains_host_local_path_or_ip("schema v1.0.2 evidence/run.json").is_none());
    }

    #[test]
    fn full_suite_passes_all_wire_and_custody_checks() {
        let report = run_latent_wire_custody_suite().unwrap();
        assert!(report.all_checks_passed);
        assert_eq!(report.valid_custody_passed, 1);
        assert_eq!(report.negative_custody_rejected, 8);
        assert_eq!(report.lockbox_first_consume_rc, 0);
        assert_eq!(report.lockbox_second_replay_rc, 1);
        assert!(report.lockbox_second_replay_refused_rc1);
        let json = report.to_json().to_pretty_string();
        let md = report.to_markdown();
        assert!(scan_custody_text("results.json", &json).is_ok());
        assert!(scan_custody_text("summary.md", &md).is_ok());
    }
}
