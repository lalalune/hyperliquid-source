//! Arbitrary-precision modular exponentiation (`base^exp mod modulus`) and the
//! standard `0x05` Ethereum MODEXP precompile.
//!
//! Node #115 binary anchors (`artifacts/node/115/hl-node`):
//! - **Berlin / EIP-2565** (used for `Paris`, `Cancun`, `Prague` when unscaled):
//!   adapter `0x5c0ac80` -> `0x5c09890`, gas calculator `0x5c0a9e0`.
//!   - Minimum gas `200` (`0xc8`), checked first (`gas_limit < 200` -> `OutOfGas`).
//!   - `base_len > u64::MAX || mod_len > u64::MAX` -> `PrecompileResult::Failed`.
//!   - `exp_len > u64::MAX` saturates to `u64::MAX` (`0x5c09bba..0x5c09bc1`).
//!   - `words = max(base_len, mod_len).div_ceil(8)`, `mult_complexity = words^2`,
//!     `adj_exp_len` uses multiplier `8` beyond 32 bytes, divisor `3`, floor `200`.
//! - **Osaka / EIP-7823 + EIP-7883** (used for `Osaka`, `Amsterdam`, AND for the
//!   scaled-precompile table entry `0x46a0eb0 -> 0x6492f70 -> 0x5c0b080` div `10`):
//!   adapter `0x5c0abe0` -> `0x5c0b080`, gas calculator `0x5c0a7d0`.
//!   - Minimum gas `500` (`0x1f4`), checked first (`gas_limit < 500` -> `OutOfGas`).
//!   - EIP-7823 cap: `base_len > 1024 || exp_len > 1024 || mod_len > 1024` ->
//!     `PrecompileResult::Failed` (`0x8000000000000007`).
//!   - EIP-7883 gas: `mult_complexity = 16` when `max_len <= 32`, else
//!     `2 * ceil(max_len / 8)^2`; `adj_exp_len` uses multiplier `16` beyond 32 bytes;
//!     divisor `1`; floor `500`.
//! - Core arithmetic `0x5bed650` -> `0x1462150`, left-zero-padding `0x5c0bc00`.

use crate::fork_state::HyperEvmSpecId;
use crate::interpreter::PrecompileResult;
use crate::precompile_error::PrecompileError;
use crate::u256::U256;

/// EIP-2565 minimum MODEXP gas (`0x5c098a4`: `cmp rcx, 0xc8`).
pub const MODEXP_BERLIN_MIN_GAS: u64 = 200;

/// EIP-7883 minimum MODEXP gas (`0x5c0b094`: `cmp rcx, 0x1f4`).
pub const MODEXP_OSAKA_MIN_GAS: u64 = 500;

/// EIP-7823 per-length byte cap for Osaka MODEXP (`0x5c0b39d`: `cmp rax, 0x400`).
pub const MODEXP_OSAKA_MAX_LEN: u64 = 1024;

// ---- header & gas calculation ---------------------------------------------------------

fn read_header_u256(input: &[u8], offset: usize) -> U256 {
    let mut buf = [0u8; 32];
    if offset < input.len() {
        let avail = (input.len() - offset).min(32);
        buf[..avail].copy_from_slice(&input[offset..offset + avail]);
    }
    U256::from_be_bytes(buf)
}

/// Read the first `min(exp_len, 32)` bytes of `exp` (zero-padded on the right if
/// `input` ends early) and right-align them in a `U256` (`0x5c09ca0` / `0x5c0b4a7`).
fn read_exp_head(input: &[u8], base_len: u64, exp_len: u64) -> U256 {
    let take = exp_len.min(32) as usize;
    if take == 0 {
        return U256::ZERO;
    }
    let mut buf = [0u8; 32];
    if let Some(exp_start) = usize::try_from(base_len)
        .ok()
        .and_then(|b| 96usize.checked_add(b))
    {
        if exp_start < input.len() {
            let avail = (input.len() - exp_start).min(take);
            let dst_start = 32 - take;
            buf[dst_start..dst_start + avail].copy_from_slice(&input[exp_start..exp_start + avail]);
        }
    }
    U256::from_be_bytes(buf)
}

fn u256_highest_bit_index(v: &U256) -> u64 {
    for limb_idx in (0..4).rev() {
        let w = v.0[limb_idx];
        if w != 0 {
            return (limb_idx as u64) * 64 + (63 - u64::from(w.leading_zeros()));
        }
    }
    0
}

fn adjusted_exp_len(exp_len: u64, exp_head: &U256, tail_multiplier: u64) -> u64 {
    let head_bits = if exp_head.is_zero() {
        0
    } else {
        u256_highest_bit_index(exp_head)
    };
    if exp_len <= 32 {
        head_bits
    } else {
        (exp_len - 32)
            .saturating_mul(tail_multiplier)
            .saturating_add(head_bits)
    }
}

/// Exact `u64` ceiling division by 8 without overflowing at `u64::MAX` (`0x5c0ab0d`).
#[inline]
const fn words_ceil_8(len: u64) -> u64 {
    (len >> 3) + if (len & 7) != 0 { 1 } else { 0 }
}

/// Exact 128-bit by 64-bit multiplication into a `U256` (at most 192 bits).
fn mul_u128_u64_to_u256(a: u128, b: u64) -> U256 {
    let a_lo = a as u64;
    let a_hi = (a >> 64) as u64;
    let p0 = u128::from(a_lo) * u128::from(b);
    let p1 = u128::from(a_hi) * u128::from(b);
    let lo = p0 as u64;
    let mid_sum = (p0 >> 64) + (p1 as u64 as u128);
    let mid = mid_sum as u64;
    let hi = (p1 >> 64) as u64 + (mid_sum >> 64) as u64;
    U256([lo, mid, hi, 0])
}

/// Compute Berlin / EIP-2565 MODEXP gas (`#115` `0x5c0a9e0`).
pub fn modexp_gas_berlin(base_len: u64, exp_len: u64, mod_len: u64, exp_head: &U256) -> u64 {
    let iter_count = adjusted_exp_len(exp_len, exp_head, 8).max(1);
    let max_len = base_len.max(mod_len);
    let words = u128::from(words_ceil_8(max_len));
    let mult_complexity = words * words;
    let product = mul_u128_u64_to_u256(mult_complexity, iter_count);
    let quot = product.div_rem(U256::from_u64(3)).0;
    match quot.to_u64() {
        Some(v) => v.max(MODEXP_BERLIN_MIN_GAS),
        None => u64::MAX,
    }
}

/// Compute Osaka / EIP-7883 MODEXP gas (`#115` `0x5c0a7d0`).
pub fn modexp_gas_osaka(base_len: u64, exp_len: u64, mod_len: u64, exp_head: &U256) -> u64 {
    let iter_count = adjusted_exp_len(exp_len, exp_head, 16).max(1);
    let max_len = base_len.max(mod_len);
    let mult_complexity = if max_len <= 32 {
        16u128
    } else {
        let words = u128::from(words_ceil_8(max_len));
        2 * words * words
    };
    let product = mul_u128_u64_to_u256(mult_complexity, iter_count);
    match product.to_u64() {
        Some(v) => v.max(MODEXP_OSAKA_MIN_GAS),
        None => u64::MAX,
    }
}

// ---- arbitrary-precision unsigned big integer (base 2^32, little-endian limbs) --------

/// Minimal pure-Rust arbitrary-precision non-negative integer in little-endian `u32` limbs.
/// Invariant: no trailing zero limbs (zero is represented by an empty limb vector).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct BigUint {
    limbs: Vec<u32>,
}

impl BigUint {
    fn zero() -> Self {
        Self { limbs: Vec::new() }
    }

    fn one() -> Self {
        Self { limbs: vec![1] }
    }

    fn is_zero(&self) -> bool {
        self.limbs.is_empty()
    }

    fn is_one(&self) -> bool {
        self.limbs.len() == 1 && self.limbs[0] == 1
    }

    fn trim(&mut self) {
        while self.limbs.last() == Some(&0) {
            self.limbs.pop();
        }
    }

    /// Parse a big-endian byte slice that is conceptually right-padded with zeros to
    /// `total_len` bytes, without allocating an intermediate padded byte buffer.
    fn from_be_right_padded(raw: &[u8], total_len: usize) -> Self {
        if total_len == 0 {
            return Self::zero();
        }
        let present = raw.len().min(total_len);
        // Find the first non-zero byte within `raw[..present]`.
        let first_nz = match raw[..present].iter().position(|&b| b != 0) {
            Some(pos) => pos,
            None => return Self::zero(),
        };
        let sig_bytes = total_len - first_nz;
        let num_limbs = sig_bytes.div_ceil(4);
        let mut limbs = vec![0u32; num_limbs];

        // Byte at logical index `idx` (0 = MSB, total_len-1 = LSB) sits at byte offset
        // `pos_from_lsb = total_len - 1 - idx` from the least-significant byte.
        for (idx, &byte) in raw[first_nz..present].iter().enumerate() {
            let logical_idx = first_nz + idx;
            let pos_from_lsb = total_len - 1 - logical_idx;
            let limb_idx = pos_from_lsb / 4;
            let byte_shift = (pos_from_lsb % 4) * 8;
            limbs[limb_idx] |= u32::from(byte) << byte_shift;
        }
        let mut out = Self { limbs };
        out.trim();
        out
    }

    /// Encode as big-endian bytes left-padded (or tail-sliced) to `out_len` bytes.
    fn to_be_bytes_padded(&self, out_len: usize) -> Vec<u8> {
        let mut out = vec![0u8; out_len];
        for (limb_idx, &limb) in self.limbs.iter().enumerate() {
            let bytes = limb.to_le_bytes();
            for (b_off, &b) in bytes.iter().enumerate() {
                let pos_from_lsb = limb_idx * 4 + b_off;
                if pos_from_lsb < out_len {
                    out[out_len - 1 - pos_from_lsb] = b;
                }
            }
        }
        out
    }

    fn cmp_slice(a: &[u32], b: &[u32]) -> core::cmp::Ordering {
        let a_len = a.iter().rposition(|&x| x != 0).map_or(0, |i| i + 1);
        let b_len = b.iter().rposition(|&x| x != 0).map_or(0, |i| i + 1);
        match a_len.cmp(&b_len) {
            core::cmp::Ordering::Equal => {
                for i in (0..a_len).rev() {
                    match a[i].cmp(&b[i]) {
                        core::cmp::Ordering::Equal => continue,
                        ord => return ord,
                    }
                }
                core::cmp::Ordering::Equal
            }
            ord => ord,
        }
    }

    fn mul(&self, other: &Self) -> Self {
        if self.is_zero() || other.is_zero() {
            return Self::zero();
        }
        let mut prod = vec![0u32; self.limbs.len() + other.limbs.len()];
        for (i, &a) in self.limbs.iter().enumerate() {
            let a64 = u64::from(a);
            let mut carry = 0u64;
            for (j, &b) in other.limbs.iter().enumerate() {
                let acc = u64::from(prod[i + j]) + a64 * u64::from(b) + carry;
                prod[i + j] = acc as u32;
                carry = acc >> 32;
            }
            prod[i + other.limbs.len()] = carry as u32;
        }
        let mut out = Self { limbs: prod };
        out.trim();
        out
    }

    /// Compute `self % modulus` using Knuth's Algorithm D in base `2^32`.
    /// Caller guarantees `!modulus.is_zero()`.
    fn rem(&self, modulus: &Self) -> Self {
        debug_assert!(!modulus.is_zero());
        match Self::cmp_slice(&self.limbs, &modulus.limbs) {
            core::cmp::Ordering::Less => return self.clone(),
            core::cmp::Ordering::Equal => return Self::zero(),
            core::cmp::Ordering::Greater => {}
        }

        let n = modulus.limbs.len();
        if n == 1 {
            let d = u64::from(modulus.limbs[0]);
            let mut r = 0u64;
            for &limb in self.limbs.iter().rev() {
                r = ((r << 32) | u64::from(limb)) % d;
            }
            return if r == 0 {
                Self::zero()
            } else {
                Self { limbs: vec![r as u32] }
            };
        }

        // D1. Normalize so the top bit of `v[n - 1]` is set (`v[n - 1] >= 2^31`).
        let shift = modulus.limbs[n - 1].leading_zeros();
        let mut v = vec![0u32; n];
        shl_limbs(&modulus.limbs, shift, &mut v);

        let mut u = vec![0u32; self.limbs.len() + 1];
        shl_limbs(&self.limbs, shift, &mut u);

        let m = self.limbs.len() - n;
        let vn1 = u64::from(v[n - 1]);
        let vn2 = u64::from(v[n - 2]);

        // D2..D7. Main quotient-digit loop from `m` down to `0`.
        for j in (0..=m).rev() {
            let (mut q_hat, mut r_hat) = if u64::from(u[j + n]) >= vn1 {
                (u64::from(u32::MAX), u64::from(u[j + n - 1]) + vn1)
            } else {
                let num = (u64::from(u[j + n]) << 32) | u64::from(u[j + n - 1]);
                (num / vn1, num % vn1)
            };

            // Refine `q_hat` so it is at most 1 above the true quotient digit.
            while r_hat < (1u64 << 32)
                && q_hat * vn2 > ((r_hat << 32) | u64::from(u[j + n - 2]))
            {
                q_hat -= 1;
                r_hat += vn1;
            }

            if q_hat == 0 {
                continue;
            }

            // D4. Multiply and subtract `q_hat * v` from `u[j..=j+n]`.
            let mut borrow = 0i128;
            for i in 0..n {
                let p = i128::from(q_hat) * i128::from(v[i]);
                let diff = i128::from(u[j + i]) - (p & 0xffff_ffff) - borrow;
                u[j + i] = (diff & 0xffff_ffff) as u32;
                borrow = (p >> 32) - (diff >> 32);
            }
            let final_diff = i128::from(u[j + n]) - borrow;
            u[j + n] = (final_diff & 0xffff_ffff) as u32;

            // D6. Rare add-back when `q_hat` was 1 too large.
            if final_diff < 0 {
                let mut carry = 0u64;
                for i in 0..n {
                    let sum = u64::from(u[j + i]) + u64::from(v[i]) + carry;
                    u[j + i] = sum as u32;
                    carry = sum >> 32;
                }
                u[j + n] = u[j + n].wrapping_add(carry as u32);
            }
        }

        // D8. Unnormalize remainder `u[0..n]` by shifting right by `shift`.
        let mut rem_limbs = vec![0u32; n];
        shr_limbs(&u[..n], shift, &mut rem_limbs);
        let mut out = Self { limbs: rem_limbs };
        out.trim();
        out
    }
}

fn shl_limbs(src: &[u32], shift: u32, dst: &mut [u32]) {
    if shift == 0 {
        dst[..src.len()].copy_from_slice(src);
        for d in &mut dst[src.len()..] {
            *d = 0;
        }
        return;
    }
    let mut carry = 0u32;
    for (i, &w) in src.iter().enumerate() {
        dst[i] = (w << shift) | carry;
        carry = w >> (32 - shift);
    }
    if dst.len() > src.len() {
        dst[src.len()] = carry;
        for d in &mut dst[src.len() + 1..] {
            *d = 0;
        }
    }
}

fn shr_limbs(src: &[u32], shift: u32, dst: &mut [u32]) {
    if shift == 0 {
        dst.copy_from_slice(src);
        return;
    }
    let mut carry = 0u32;
    for i in (0..src.len()).rev() {
        let w = src[i];
        dst[i] = (w >> shift) | carry;
        carry = w << (32 - shift);
    }
}

/// Compute `base^exp mod modulus` for big-endian byte inputs right-padded with zeros
/// to `(base_len, exp_len, mod_len)`, returning a big-endian byte vector of length
/// `mod_len`.
pub fn modexp_bytes(
    base_raw: &[u8],
    base_len: usize,
    exp_raw: &[u8],
    exp_len: usize,
    mod_raw: &[u8],
    mod_len: usize,
) -> Vec<u8> {
    if mod_len == 0 {
        return Vec::new();
    }
    let modulus = BigUint::from_be_right_padded(mod_raw, mod_len);
    if modulus.is_zero() || modulus.is_one() {
        return vec![0u8; mod_len];
    }

    // Find the first non-zero byte of `exp` (trailing bytes beyond `exp_raw.len()` are 0).
    let exp_present = exp_raw.len().min(exp_len);
    let Some(first_nz) = exp_raw[..exp_present].iter().position(|&b| b != 0) else {
        // exp == 0 and modulus > 1 => 1 (including 0^0 mod m == 1).
        let mut out = vec![0u8; mod_len];
        out[mod_len - 1] = 1;
        return out;
    };

    let base = BigUint::from_be_right_padded(base_raw, base_len).rem(&modulus);
    if base.is_zero() {
        // exp > 0 and base ≡ 0 (mod m) => 0.
        return vec![0u8; mod_len];
    }
    if base.is_one() {
        let mut out = vec![0u8; mod_len];
        out[mod_len - 1] = 1;
        return out;
    }

    // MSB-to-LSB binary square-and-multiply across `[first_nz .. exp_len)`.
    let mut acc = BigUint::one();
    let first_byte = exp_raw[first_nz];
    let top_bit = 7 - first_byte.leading_zeros() as usize;

    // First byte starting from its highest set bit.
    for bit in (0..=top_bit).rev() {
        acc = acc.mul(&acc).rem(&modulus);
        if (first_byte >> bit) & 1 != 0 {
            acc = acc.mul(&base).rem(&modulus);
        }
    }

    // Remaining present bytes of `exp`.
    for &byte in &exp_raw[first_nz + 1..exp_present] {
        for bit in (0..8).rev() {
            acc = acc.mul(&acc).rem(&modulus);
            if (byte >> bit) & 1 != 0 {
                acc = acc.mul(&base).rem(&modulus);
            }
        }
    }

    // Conceptual trailing zero bytes of `exp` when input is shorter than `exp_len`.
    let trailing_zero_bytes = exp_len - exp_present;
    for _ in 0..trailing_zero_bytes {
        if acc.is_zero() || acc.is_one() {
            break;
        }
        for _ in 0..8 {
            acc = acc.mul(&acc).rem(&modulus);
            if acc.is_zero() || acc.is_one() {
                break;
            }
        }
    }

    acc.to_be_bytes_padded(mod_len)
}

fn slice_from_offset(input: &[u8], offset: u64, len: u64) -> &[u8] {
    if len == 0 {
        return &[];
    }
    let Some(start) = usize::try_from(offset).ok() else {
        return &[];
    };
    if start >= input.len() {
        return &[];
    }
    let avail = input.len() - start;
    let take = usize::try_from(len).map_or(avail, |l| l.min(avail));
    &input[start..start + take]
}

fn execute_modexp_body(
    input: &[u8],
    base_len: u64,
    exp_len: u64,
    mod_len: u64,
    gas_used: u64,
) -> PrecompileResult {
    if mod_len == 0 {
        return PrecompileResult::Ok { gas_used, output: Vec::new() };
    }

    let (Ok(b_len), Ok(e_len), Ok(m_len)) = (
        usize::try_from(base_len),
        usize::try_from(exp_len),
        usize::try_from(mod_len),
    ) else {
        return PrecompileResult::OutOfGas;
    };

    let base_off = 96u64;
    let exp_off = base_off.saturating_add(base_len);
    let mod_off = exp_off.saturating_add(exp_len);

    let base_raw = slice_from_offset(input, base_off, base_len);
    let exp_raw = slice_from_offset(input, exp_off, exp_len);
    let mod_raw = slice_from_offset(input, mod_off, mod_len);

    let output = modexp_bytes(base_raw, b_len, exp_raw, e_len, mod_raw, m_len);
    PrecompileResult::Ok { gas_used, output }
}

/// Execute the Berlin / EIP-2565 `0x05` MODEXP precompile (`#115` `0x5c09890`).
pub fn run_modexp_berlin(input: &[u8], gas_limit: u64) -> PrecompileResult {
    // 1. Minimum gas precheck (0x5c098a4: cmp rcx, 0xc8).
    if gas_limit < MODEXP_BERLIN_MIN_GAS {
        return PrecompileResult::OutOfGas;
    }

    // 2. Parse header lengths (right-padded with zeros if input < 96 bytes).
    let base_len_w = read_header_u256(input, 0);
    let exp_len_w = read_header_u256(input, 32);
    let mod_len_w = read_header_u256(input, 64);

    // 3. base_len and mod_len must fit in u64 (0x5c09b30..0x5c09b6d -> tag 7 / Failed);
    //    exp_len saturates to u64::MAX (0x5c09bba..0x5c09bc1).
    let (Some(base_len), Some(mod_len)) = (base_len_w.to_u64(), mod_len_w.to_u64()) else {
        return PrecompileResult::Failed(Some(PrecompileError::ModexpInputLimit));
    };
    let exp_len = exp_len_w.to_u64().unwrap_or(u64::MAX);

    let exp_head = read_exp_head(input, base_len, exp_len);
    let gas = modexp_gas_berlin(base_len, exp_len, mod_len, &exp_head);
    if gas > gas_limit {
        return PrecompileResult::OutOfGas;
    }

    execute_modexp_body(input, base_len, exp_len, mod_len, gas)
}

/// Execute the Osaka / EIP-7823 + EIP-7883 `0x05` MODEXP precompile (`#115` `0x5c0b080`).
pub fn run_modexp_osaka(input: &[u8], gas_limit: u64) -> PrecompileResult {
    // 1. Minimum gas precheck (0x5c0b094: cmp rcx, 0x1f4).
    if gas_limit < MODEXP_OSAKA_MIN_GAS {
        return PrecompileResult::OutOfGas;
    }

    // 2. Parse header lengths (right-padded with zeros if input < 96 bytes).
    let base_len_w = read_header_u256(input, 0);
    let exp_len_w = read_header_u256(input, 32);
    let mod_len_w = read_header_u256(input, 64);

    // 3. EIP-7823 upper bound: each length <= 1024 bytes (0x5c0b306..0x5c0b3c7 -> tag 7 / Failed).
    let (Some(base_len), Some(exp_len), Some(mod_len)) =
        (base_len_w.to_u64(), exp_len_w.to_u64(), mod_len_w.to_u64())
    else {
        return PrecompileResult::Failed(Some(PrecompileError::ModexpInputLimit));
    };
    if base_len > MODEXP_OSAKA_MAX_LEN
        || exp_len > MODEXP_OSAKA_MAX_LEN
        || mod_len > MODEXP_OSAKA_MAX_LEN
    {
        return PrecompileResult::Failed(Some(PrecompileError::ModexpInputLimit));
    }

    let exp_head = read_exp_head(input, base_len, exp_len);
    let gas = modexp_gas_osaka(base_len, exp_len, mod_len, &exp_head);
    if gas > gas_limit {
        return PrecompileResult::OutOfGas;
    }

    execute_modexp_body(input, base_len, exp_len, mod_len, gas)
}

/// Execute the standard `0x05` MODEXP precompile for the given HyperEVM hardfork spec.
///
/// Uses EIP-7823 + EIP-7883 (`0x5c0b080`) on `Osaka` and `Amsterdam`, and
/// EIP-2565 (`0x5c09890`) on `Paris`, `Cancun`, and `Prague`.
pub fn run_modexp(spec: HyperEvmSpecId, input: &[u8], gas_limit: u64) -> PrecompileResult {
    if spec >= HyperEvmSpecId::Osaka {
        run_modexp_osaka(input, gas_limit)
    } else {
        run_modexp_berlin(input, gas_limit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn modexp_input(base: &[u8], exp: &[u8], modulus: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(96 + base.len() + exp.len() + modulus.len());
        out.extend_from_slice(&U256::from_u64(base.len() as u64).to_be_bytes());
        out.extend_from_slice(&U256::from_u64(exp.len() as u64).to_be_bytes());
        out.extend_from_slice(&U256::from_u64(modulus.len() as u64).to_be_bytes());
        out.extend_from_slice(base);
        out.extend_from_slice(exp);
        out.extend_from_slice(modulus);
        out
    }

    #[test]
    fn basic_modexp_and_edge_cases() {
        // 3^5 mod 7 = 243 mod 7 = 5
        let inp = modexp_input(&[3], &[5], &[7]);
        assert_eq!(
            run_modexp_berlin(&inp, 200),
            PrecompileResult::Ok { gas_used: 200, output: vec![5] }
        );
        assert_eq!(run_modexp_berlin(&inp, 199), PrecompileResult::OutOfGas);
        assert_eq!(
            run_modexp_osaka(&inp, 500),
            PrecompileResult::Ok { gas_used: 500, output: vec![5] }
        );
        assert_eq!(run_modexp_osaka(&inp, 499), PrecompileResult::OutOfGas);

        // mod == 0 -> all-zero output of mod_len bytes
        let zero_mod = modexp_input(&[3], &[5], &[0, 0, 0, 0]);
        assert_eq!(
            run_modexp_berlin(&zero_mod, 200),
            PrecompileResult::Ok { gas_used: 200, output: vec![0, 0, 0, 0] }
        );

        // mod == 1 -> all-zero output of mod_len bytes
        let one_mod = modexp_input(&[3], &[0], &[0, 1]);
        assert_eq!(
            run_modexp_berlin(&one_mod, 200),
            PrecompileResult::Ok { gas_used: 200, output: vec![0, 0] }
        );

        // 0^0 mod 5 == 1, left-padded to mod_len
        let zero_pow_zero = modexp_input(&[0], &[0], &[0, 0, 5]);
        assert_eq!(
            run_modexp_berlin(&zero_pow_zero, 200),
            PrecompileResult::Ok { gas_used: 200, output: vec![0, 0, 1] }
        );

        // Empty input => base_len = exp_len = mod_len = 0 => empty output, min gas.
        assert_eq!(
            run_modexp_berlin(&[], 200),
            PrecompileResult::Ok { gas_used: 200, output: vec![] }
        );
        assert_eq!(
            run_modexp_osaka(&[], 500),
            PrecompileResult::Ok { gas_used: 500, output: vec![] }
        );
    }

    #[test]
    fn knuth_d_add_back_trigger_vectors() {
        // Genuine n = 3 Knuth Algorithm D6 add-back trigger (shift == 0):
        //   u = [0x0000_0000, 0xffff_ffff, 0x8000_0000, 0x7fff_ffff]
        //   v = [0xffff_ffff, 0x0000_0001, 0x8000_0000]
        // D3 yields q_hat = 0xffff_ffff, r_hat = 0; q_hat * v[1] == u[1] so q_hat is not
        // decremented, D4 computes u - q_hat * v = -0xffff_fffe_0000_0001 < 0, and D6 adds v back.
        let u_val: u128 = 0x7fff_ffff_8000_0000_ffff_ffff_0000_0000u128;
        let v_val: u128 = 0x0000_0000_8000_0000_0000_0001_ffff_ffffu128;
        let expected_rem: u128 = 0x0000_0000_7fff_ffff_0000_0003_ffff_fffeu128;
        assert_eq!(u_val % v_val, expected_rem);
        let u = BigUint::from_be_right_padded(&u_val.to_be_bytes(), 16);
        let v = BigUint::from_be_right_padded(&v_val.to_be_bytes(), 16);
        assert_eq!(u.rem(&v).to_be_bytes_padded(16), expected_rem.to_be_bytes());

        // Same n = 3 D6 add-back path with normalization shift > 0 (shift == 3):
        // shifting u and v right by 3 bits sets v[2].leading_zeros() == 3 while keeping
        // u_norm - q_hat * v_norm = -0xffff_fff7_0000_0008 < 0.
        let u_shifted = u_val >> 3;
        let v_shifted = v_val >> 3;
        let expected_shifted_rem = u_shifted % v_shifted;
        let us = BigUint::from_be_right_padded(&u_shifted.to_be_bytes(), 16);
        let vs = BigUint::from_be_right_padded(&v_shifted.to_be_bytes(), 16);
        assert_eq!(us.rem(&vs).to_be_bytes_padded(16), expected_shifted_rem.to_be_bytes());

        // Also exercise the D3 u[j + n] >= vn1 saturation path on a 2-limb divisor.
        let u2_val: u128 = 0x8000_0000_7fff_ffff_0000_0000u128;
        let v2_val: u128 = 0x8000_0000_ffff_ffffu128;
        let u2 = BigUint::from_be_right_padded(&u2_val.to_be_bytes(), 16);
        let v2 = BigUint::from_be_right_padded(&v2_val.to_be_bytes(), 16);
        assert_eq!(u2.rem(&v2).to_be_bytes_padded(16), (u2_val % v2_val).to_be_bytes());
    }

    #[test]
    fn osaka_eip7823_size_limit_and_precedence() {
        let mut header = [0u8; 96];
        header[..32].copy_from_slice(&U256::from_u64(1025).to_be_bytes());
        // Gas precheck (< 500) precedes EIP-7823 size check (0x5c0b094 vs 0x5c0b3b0).
        assert_eq!(run_modexp_osaka(&header, 499), PrecompileResult::OutOfGas);
        assert!(matches!(run_modexp_osaka(&header, 500), PrecompileResult::Failed(Some(_))));

        // 1024 bytes is admitted on Osaka.
        header[..32].copy_from_slice(&U256::from_u64(1024).to_be_bytes());
        header[64..96].copy_from_slice(&U256::from_u64(1).to_be_bytes());
        // max_len = 1024 -> words = 128 -> mult_complexity = 2 * 128^2 = 32768, iter = 1 => gas = 32768.
        assert_eq!(run_modexp_osaka(&header, 32_767), PrecompileResult::OutOfGas);
        assert_eq!(
            run_modexp_osaka(&header, 32_768),
            PrecompileResult::Ok { gas_used: 32_768, output: vec![0] }
        );

        // On Berlin, 1025 bytes is admitted: words = ceil(1025/8) = 129, 129^2 / 3 = 5547.
        header[..32].copy_from_slice(&U256::from_u64(1025).to_be_bytes());
        assert_eq!(run_modexp_berlin(&header, 5546), PrecompileResult::OutOfGas);
        assert_eq!(
            run_modexp_berlin(&header, 5547),
            PrecompileResult::Ok { gas_used: 5547, output: vec![0] }
        );
    }
}
