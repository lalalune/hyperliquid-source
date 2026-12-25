#![forbid(unsafe_code)]
//! Independent clean-room reconstruction of node #115 FDE 0x421b2e0..0x421b42b (331 B):
//! token display-name resolver (`l1/src/spot_meta.rs:119:33`, GOT slot 0x64e5050).

pub mod spot;

use base::{outcome_of_token, SpotMeta};
use spot::spot_token_name;
use std::hint::black_box;

#[inline]
fn add_clamped(a: u64, b: u64) -> u64 {
    let (sum, overflowed) = a.overflowing_add(b);
    if overflowed {
        a.saturating_add(b)
    } else {
        sum
    }
}

/// Target `0x421b2e0..0x421b42b` (331 B):
/// - Calls `outcome_of_token(&meta.outcome_tracker, token)` (GOT `0x64e5a60` -> `0x3c087b0`).
/// - On `Ok(Some((outcome, side)))`, formats `"+{idx}"` where
///   `idx = add_clamped(outcome.saturating_mul(10), side as u64)`.
/// - Otherwise delegates to `spot_token_name(meta, token)`: `"USDC"` for token 0,
///   else `meta.token_infos.get(token).unwrap().name.clone()`.
#[inline(never)]
pub fn token_display_name_421b2e0(token: usize, meta: &SpotMeta) -> String {
    let opt = match outcome_of_token(&meta.outcome_tracker, token) {
        Ok(Some(v)) => Some(v),
        _ => None,
    };
    if let Some((outcome, side)) = opt {
        let idx = add_clamped(outcome.saturating_mul(10), side as u64);
        format!("+{idx}")
    } else {
        spot_token_name(meta, token)
    }
}

#[inline(never)]
pub fn anchor_all() {
    black_box(token_display_name_421b2e0 as fn(usize, &SpotMeta) -> String);
    black_box(spot_token_name as fn(&SpotMeta, usize) -> String);
    black_box(outcome_of_token);
}

#[cfg(test)]
mod tests {
    use super::*;
    use base::{OutcomeSide, OutcomeTracker, TokenInfo};
    use std::mem::{offset_of, size_of};

    fn sample_meta(tracker: OutcomeTracker) -> SpotMeta {
        SpotMeta {
            _head: [0; 0x18],
            token_infos: vec![
                TokenInfo::with_name("IGNORED_ZERO"),
                TokenInfo::with_name("PURR"),
                TokenInfo::with_name(""),
            ],
            _mid: [0; 0x18],
            outcome_tracker: tracker,
        }
    }

    #[test]
    fn node115_struct_layouts_match_binary_offsets() {
        assert_eq!(size_of::<TokenInfo>(), 0x158);
        assert_eq!(offset_of!(TokenInfo, name), 0x30);
        assert_eq!(offset_of!(SpotMeta, token_infos), 0x18);
        assert_eq!(offset_of!(SpotMeta, outcome_tracker), 0x48);
        assert_eq!(size_of::<Result<Option<(u64, OutcomeSide)>, base::LookupErr>>(), 16);
    }

    #[test]
    fn non_outcome_usdc_named_and_empty() {
        let meta = sample_meta(OutcomeTracker::empty());
        assert_eq!(token_display_name_421b2e0(0, &meta), "USDC");
        assert_eq!(token_display_name_421b2e0(1, &meta), "PURR");
        assert_eq!(token_display_name_421b2e0(2, &meta), "");
    }

    #[test]
    #[should_panic]
    fn non_outcome_oob_panics() {
        let meta = sample_meta(OutcomeTracker::empty());
        let _ = token_display_name_421b2e0(3, &meta);
    }

    #[test]
    fn outcome_formatting_and_saturation() {
        assert_eq!(add_clamped(0u64.saturating_mul(10), 0), 0);
        assert_eq!(add_clamped(7u64.saturating_mul(10), 1), 71);
        assert_eq!(add_clamped(u64::MAX.saturating_mul(10), 1), u64::MAX);
        assert_eq!(add_clamped((u64::MAX / 10).saturating_mul(10), 1), u64::MAX - 4);
    }
}
