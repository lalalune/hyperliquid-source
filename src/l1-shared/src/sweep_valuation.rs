//! Reductions of the agent-sweep valuation dispatcher, node #115 `0x2c32960` (`[0x2c32960, 0x2c3323d)`).
//!
//! The sweep selection callback `0x24e5f90` calls the dispatcher with tags 0..=4 and keeps an owner
//! when any result is nonzero. This module reconstructs what the dispatcher does with the values its
//! helpers return for tags 0, 1 and 4, and what the tag-1 helper `0x3bf4cb0` sums ([`spot_total`]);
//! pricing helpers stay inputs here. Evidence:
//! `research/work-items/RE-001-i3914-l1-shared-ownership-dispatch-tags` (the dispatcher bytes are
//! interpreted over 1,557 vectors; tags 2 and 3 are covered by the earlier tag2-zero and tag3-net packets)
//! and `research/work-items/RE-001-i3914-l1-shared-ownership-spot-sum` (`0x3bf4cb0`, 903 vectors).
//!
//! [`select_owners`] is the selection callback itself (`0x24e5f90`, evidence
//! `research/work-items/RE-001-i3914-l1-shared-sweep-selection-exec`); [`owner_set`] is the set builder
//! `0x2a8ccc0` around it (`research/work-items/RE-001-i3914-l1-shared-owner-set-exec`).
//!
//! Panics are returned as values so a caller can compare them with the target's panic sites.

/// Number of owner buckets the selection callback `0x24e5f90` cycles through (`tail % 40`).
pub const SWEEP_BUCKETS: u64 = 40;

/// Bucket of an owner key in `0x24e5f90`: the key's last eight bytes (row `+0x54`) as a little-endian
/// `u64`, modulo 40.
pub fn sweep_bucket(key: &[u8; 20]) -> u64 {
    let mut tail = [0u8; 8];
    tail.copy_from_slice(&key[12..]);
    u64::from_le_bytes(tail) % SWEEP_BUCKETS
}

/// `0x24e5f90`: appends to `kept`, in input order, every owner key the sweep keeps. A key outside bucket
/// `old_counter` is kept without any call. A key in it is kept when `value(key, tag)` (the dispatcher
/// `0x2c32960`) is nonzero for one of tags 0..=4, asked in that order and no further than the first
/// nonzero; otherwise when `listed(key)` (the `0x4716880` lookup on exchange `+0x3c58` finds an entry).
/// An `old_counter` of 40 or more selects no bucket, so every key is kept.
pub fn select_owners(
    kept: &mut Vec<[u8; 20]>,
    keys: &[[u8; 20]],
    old_counter: u64,
    mut value: impl FnMut(&[u8; 20], u8) -> u64,
    mut listed: impl FnMut(&[u8; 20]) -> bool,
) {
    for key in keys {
        if sweep_bucket(key) != old_counter || (0..5).any(|tag| value(key, tag) != 0) || listed(key) {
            kept.push(*key);
        }
    }
}

/// `0x2a8ccc0`: the owner set the sweep `0x3be7fc0` receives. The target runs [`select_owners`] in
/// parallel over the rows of exchange `+0x968` (rayon bridge `0x29f97e0`; the per-split Vecs are joined
/// left to right), then builds an `IndexSet<[u8; 20]>` with a fresh `RandomState`. Its capacity is the
/// number of kept keys, and the keys are inserted in input order, so a repeated key keeps its first
/// position. Evidence: `research/work-items/RE-001-i3914-l1-shared-owner-set-exec`.
pub fn owner_set(
    keys: &[[u8; 20]],
    old_counter: u64,
    value: impl FnMut(&[u8; 20], u8) -> u64,
    listed: impl FnMut(&[u8; 20]) -> bool,
) -> Vec<[u8; 20]> {
    let mut kept = Vec::new();
    select_owners(&mut kept, keys, old_counter, value, listed);
    let mut seen = std::collections::HashSet::with_capacity(kept.len());
    kept.retain(|key| seen.insert(*key));
    kept
}

/// The hash `0x2a8ccc0` computes inline for each owner key: SipHash-1-3 keyed with the set hasher
/// `(k0, k1)` over exactly the 20 key bytes (no length prefix; the last block carries length 20 in its
/// top byte). The set stores it with each entry.
pub fn owner_key_hash(k0: u64, k1: u64, key: &[u8; 20]) -> u64 {
    fn round(v: &mut [u64; 4]) {
        v[0] = v[0].wrapping_add(v[1]);
        v[1] = v[1].rotate_left(13) ^ v[0];
        v[0] = v[0].rotate_left(32);
        v[2] = v[2].wrapping_add(v[3]);
        v[3] = v[3].rotate_left(16) ^ v[2];
        v[0] = v[0].wrapping_add(v[3]);
        v[3] = v[3].rotate_left(21) ^ v[0];
        v[2] = v[2].wrapping_add(v[1]);
        v[1] = v[1].rotate_left(17) ^ v[2];
        v[2] = v[2].rotate_left(32);
    }
    let mut v = [
        k0 ^ 0x736f_6d65_7073_6575,
        k1 ^ 0x646f_7261_6e64_6f6d,
        k0 ^ 0x6c79_6765_6e65_7261,
        k1 ^ 0x7465_6462_7974_6573,
    ];
    let le8 = |at: usize| {
        let mut b = [0u8; 8];
        b.copy_from_slice(&key[at..at + 8]);
        u64::from_le_bytes(b)
    };
    let tail = u64::from(u32::from_le_bytes([key[16], key[17], key[18], key[19]])) | 20 << 56;
    for m in [le8(0), le8(8), tail] {
        v[3] ^= m;
        round(&mut v);
        v[0] ^= m;
    }
    v[2] ^= 0xff;
    for _ in 0..3 {
        round(&mut v);
    }
    v[0] ^ v[1] ^ v[2] ^ v[3]
}

/// Largest magnitude a single scaled amount keeps (`0x147ae147ae147ae`, `i64::MAX / 100`).
pub const SCALED_LIMIT: i64 = i64::MAX / 100;

/// Tag-4 values above this (`0x28f5c28f5c28f5c`, `u64::MAX / 100`) are added unscaled.
pub const UNSCALED_ABOVE: u64 = u64::MAX / 100;

/// A target panic, named by its site.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SweepPanic {
    /// `i64::MIN` reached the magnitude test: slot `0x64e00c0`, Location `library/core/src/num/mod.rs:418:5`.
    NegOverflow,
    /// A result that does not fit the signed range: `Result::unwrap` on `Err`, Location `l1/src/qtys/mod.rs:847:1`.
    Unwrap,
    /// The registry has no clearinghouse 0: `Result::unwrap` with error `0x156`,
    /// Location `l1/src/dex_registry/clearinghouses.rs:11:29`.
    NoClearinghouse,
    /// A token index at or past the metadata rows: `Option::unwrap` on `None`,
    /// Location `l1/src/spot_meta.rs:119:33`.
    NoTokenRow,
}

/// Per-token amounts above this are capped (`0x2386f26fc10000`, 10^16) unless the token is exempt.
pub const TOKEN_VALUE_CAP: u64 = 10_000_000_000_000_000;

/// What the pricing helpers return for one held token (`0x3bf61d0`, then `0x434f790`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Priced {
    /// Result of `0x3bf61d0(spot, token, ctx+0x3ad8)`; zero means the token is worth 0 and stops here.
    pub rate: u64,
    /// Result of `0x434f790(amount, token, rate, 0, spot+0x10)`: `None` when its flag bit 0 is clear.
    pub value: Option<u64>,
}

/// `0x3bf4cb0`: the sum the tag-1 helper returns for one key, over `(token, amount)` entries in
/// collection order. Token 0 counts `amount / 100` without pricing. Other tokens are priced through
/// `price`; a nonzero rate with a returned value counts that value. Except for token 1, the token must
/// have a metadata row (`token < rows`), and the value is capped at [`TOKEN_VALUE_CAP`] unless
/// `exempt(token)` (row kind 4 named `HYPE` in #115). The sum saturates at `u64::MAX`, one diagnostic
/// per overflow (Location `l1/src/qtys/mod.rs:833:1`).
pub fn spot_total(
    entries: &[(u64, u64)],
    mut price: impl FnMut(u64, u64) -> Priced,
    rows: u64,
    exempt: impl Fn(u64) -> bool,
) -> Result<Reduced<u64>, SweepPanic> {
    let mut total = 0u64;
    let mut diagnostics = 0;
    for &(token, amount) in entries {
        let part = if token == 0 {
            amount / 100
        } else {
            let priced = price(token, amount);
            if priced.rate == 0 {
                0
            } else {
                let value = priced.value.unwrap_or(0);
                if token == 1 {
                    value
                } else if token >= rows {
                    return Err(SweepPanic::NoTokenRow);
                } else if exempt(token) {
                    value
                } else {
                    value.min(TOKEN_VALUE_CAP)
                }
            }
        };
        total = match total.checked_add(part) {
            Some(sum) => sum,
            None => {
                diagnostics += 1;
                u64::MAX
            }
        };
    }
    Ok(Reduced { value: total, diagnostics })
}

/// Result of one reduction plus the number of overflow diagnostics it emitted (slot `0x64e4ea8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reduced<T> {
    pub value: T,
    pub diagnostics: u32,
}

/// `value as f64 * rate`, then to `i64`: non-finite products give 0, finite ones saturate.
/// `i64::MIN` panics and everything else is clamped to `±SCALED_LIMIT`.
pub fn scale(value: i64, rate: f64) -> Result<i64, SweepPanic> {
    let product = value as f64 * rate;
    let whole = if product.is_finite() { product as i64 } else { 0 };
    if whole == i64::MIN {
        return Err(SweepPanic::NegOverflow);
    }
    Ok(whole.clamp(-SCALED_LIMIT, SCALED_LIMIT))
}

/// Tag 0: one `(helper amount, clearinghouse rate)` pair per clearinghouse, in registry order.
/// The sum saturates per row; each saturation is one diagnostic (Location `l1/src/qtys/mod.rs:834:1`).
/// The sign of the total is not checked.
pub fn tag0(rows: &[(i64, f64)]) -> Result<Reduced<i64>, SweepPanic> {
    let mut total = 0i64;
    let mut diagnostics = 0;
    for &(value, rate) in rows {
        let part = scale(value, rate)?;
        total = match total.checked_add(part) {
            Some(sum) => sum,
            None => {
                diagnostics += 1;
                total.saturating_add(part)
            }
        };
    }
    Ok(Reduced { value: total, diagnostics })
}

/// Tag 1: the helper result must be nonnegative as `i64`.
pub fn tag1(helper: u64) -> Result<u64, SweepPanic> {
    if (helper as i64) < 0 {
        return Err(SweepPanic::Unwrap);
    }
    Ok(helper)
}

/// Tag 4: `values` are what the collector `0x23659e0` returns: one
/// `Vault::follower_equity_projection` (`0x44ab020`) of the swept user per vault, in collection order
/// (`RE-001-i3914-l1-shared-tag4-vault-equity`), `rate` is clearinghouse 0's rate and
/// `clearinghouses` the registry length. Values above `UNSCALED_ABOVE` are added as they are; the
/// others are scaled and floored at 0. The sum saturates at `u64::MAX` (one diagnostic each,
/// Location `l1/src/qtys/mod.rs:833:1`) and must end below `2^63`.
pub fn tag4(clearinghouses: usize, values: &[u64], rate: f64) -> Result<Reduced<u64>, SweepPanic> {
    if clearinghouses == 0 {
        return Err(SweepPanic::NoClearinghouse);
    }
    let mut total = 0u64;
    let mut diagnostics = 0;
    for &value in values {
        let part = if value > UNSCALED_ABOVE {
            value
        } else {
            scale(value as i64, rate)?.max(0) as u64
        };
        total = match total.checked_add(part) {
            Some(sum) => sum,
            None => {
                diagnostics += 1;
                u64::MAX
            }
        };
    }
    if (total as i64) < 0 {
        return Err(SweepPanic::Unwrap);
    }
    Ok(Reduced { value: total, diagnostics })
}
