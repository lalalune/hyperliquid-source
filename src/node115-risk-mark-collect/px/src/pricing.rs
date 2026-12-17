//! Node #115 0x44d9060. MIT. See RE-007-node115-part-risk-46-proof.
use std::collections::BTreeSet;
use std::num::NonZeroU64;

/// The field at +8 doubles as the absence marker in the collecting fold.
#[repr(C)]
#[derive(Debug, PartialEq)]
pub struct Adjustment {
    pub fraction: f64,
    pub first: NonZeroU64,
    pub second: NonZeroU64,
}

/// Semantic inputs, without assuming the container layouts preceding the two lookups.
pub struct Pricing<'a> {
    pub group: u64,
    pub decimals: &'a [u8],
    pub directional: bool,
    pub attenuated: &'a BTreeSet<u64>,
}

impl Pricing<'_> {
    /// Supply both raw 0x46a6370 results in book-offset order (+0xa8, +0xc8).
    /// The lookup is lazy because zero oracle skips both calls.
    pub fn adjustment(
        &self,
        asset: u64,
        oracle: u64,
        sides: impl FnOnce() -> (u64, u64),
    ) -> Option<Adjustment> {
        assert_eq!(asset / 10_000, self.group);
        let decimals = self.decimals[(asset % 10_000) as usize];
        assert!(decimals <= 6);
        let scale = 10_u64.pow(u32::from(6 - decimals)) as f64;
        let reference = oracle as f64 / scale;
        if reference == 0.0 {
            return None;
        }

        let (first, second) = sides();
        let first = NonZeroU64::new(first)?;
        let second = NonZeroU64::new(second)?;
        let a = first.get() as f64 / scale;
        let b = second.get() as f64 / scale;
        let mut fraction = if self.directional {
            ((a - reference).max(0.0) - (reference - b).max(0.0)) / reference
        } else {
            a.midpoint(b) / reference - 1.0
        };
        if self.attenuated.contains(&asset) {
            fraction /= 100.0;
        }
        // All three scaled nonzero u64s are in [1e-6, 2^64], so the ratio is finite.
        Some(Adjustment {
            fraction: fraction.clamp(-0.5, 0.5),
            first,
            second,
        })
    }
}
