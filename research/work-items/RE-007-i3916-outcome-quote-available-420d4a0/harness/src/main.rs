#![forbid(unsafe_code)]
//! Clean-room reconstruction of Hyperliquid node #115 outcome quote and minimum
//! available balance lookup (`0x420d4a0..0x420d5ee`, 334 B, NO-LSDA).

pub mod indexmap {
    use std::hint::black_box;

    #[repr(C)]
    pub struct Bucket<K, V> {
        pub value: V,
        pub hash: usize,
        pub key: K,
    }

    #[repr(C)]
    pub struct IndexMapCore<K, V> {
        pub entries: Vec<Bucket<K, V>>,
        pub indices: [u64; 4],
    }

    impl<K, V> IndexMapCore<K, V> {
        #[inline(never)]
        pub fn get_index_of(&self, hash: usize, key: &K) -> Option<usize> {
            black_box((self as *const _, hash, key as *const _));
            black_box(None)
        }
    }

    #[repr(C)]
    pub struct IndexMap<K, V> {
        pub core: IndexMapCore<K, V>,
        pub k0: u64,
        pub k1: u64,
    }

    impl<K: PartialEq + Copy, V> IndexMap<K, V> {
        #[inline(never)]
        pub fn hash(&self, key: &K) -> usize {
            black_box((self.k0, self.k1, *key));
            black_box(0)
        }

        #[inline]
        pub fn as_entries(&self) -> &[Bucket<K, V>] {
            &self.core.entries
        }

        pub fn get_index_of(&self, key: &K) -> Option<usize> {
            match self.as_entries() {
                [] => None,
                [x] => (*key == x.key).then_some(0),
                _ => {
                    let h = self.hash(key);
                    self.core.get_index_of(h, key)
                }
            }
        }

        pub fn get_slice_and_index(&self, key: &K) -> Option<(&[Bucket<K, V>], usize)> {
            let i = self.get_index_of(key)?;
            let entries = self.as_entries();
            let _ = &entries[i];
            Some((&entries[..=i], i))
        }
    }
}

use self::indexmap::IndexMap;
use std::cell::Cell;
use std::hint::black_box;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct User(pub [u8; 20]);

#[repr(C)]
pub struct SpotMeta {
    pub raw: [u64; 8],
}

#[repr(C)]
pub struct SpotClearinghouse {
    pub _pad0: [u64; 2],
    pub meta: SpotMeta,
}

#[repr(C)]
pub struct OutcomeSpec {
    pub _pad0: [u64; 3],
    pub tok_a: usize,
    pub _pad1: [u64; 3],
    pub tok_b: usize,
    pub _pad2: [u64; 10],
}

#[repr(C)]
pub struct OutcomeTracker {
    pub _pad0: [u64; 18],
    pub outcomes: IndexMap<u64, OutcomeSpec>,
}

#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum OutcomeErr {
    E0 = 0,
    E1 = 1,
    E2 = 2,
    E3 = 3,
    UnknownOutcome = 4,
    E5 = 5,
    E6 = 6,
    E7 = 7,
    E8 = 8,
    E9 = 9,
    E10 = 10,
    E11 = 11,
    E12 = 12,
    E13 = 13,
    E14 = 14,
    MismatchedQuote = 15,
}

/// Three-variant quote-token result matching `SpotMeta::pair_unique_quote_tokens`
/// (`0x46dfab0`): tag 1 holds an error byte at `+1`; tags 0 and 2 hold a quote token at `+8`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum QuoteSlot {
    Unique(usize),
    Other(OutcomeErr),
    Many(usize),
}

#[cfg(not(test))]
#[inline(never)]
pub fn pair_unique_quote_tokens(spec: &OutcomeSpec, meta: &SpotMeta) -> [QuoteSlot; 2] {
    black_box((spec, meta));
    black_box([QuoteSlot::Other(OutcomeErr::E0), QuoteSlot::Other(OutcomeErr::E0)])
}

#[cfg(not(test))]
#[inline(never)]
pub fn pair_available(pair: [usize; 2], s: &SpotClearinghouse, user: &Cell<User>) -> [u64; 2] {
    black_box((pair, s, user));
    black_box([0, 0])
}

#[cfg(test)]
fn pair_unique_quote_tokens(spec: &OutcomeSpec, meta: &SpotMeta) -> [QuoteSlot; 2] {
    let tag0 = meta.raw[0];
    let tag1 = meta.raw[1];
    let q0 = match tag0 {
        0 => QuoteSlot::Unique(spec.tok_a),
        2 => QuoteSlot::Many(spec.tok_a),
        _ => QuoteSlot::Other(OutcomeErr::E1),
    };
    let q1 = match tag1 {
        0 => QuoteSlot::Unique(spec.tok_b),
        2 => QuoteSlot::Many(spec.tok_b),
        _ => QuoteSlot::Other(OutcomeErr::E2),
    };
    [q0, q1]
}

#[cfg(test)]
fn pair_available(pair: [usize; 2], s: &SpotClearinghouse, _user: &Cell<User>) -> [u64; 2] {
    [s.meta.raw[2].wrapping_add(pair[0] as u64), s.meta.raw[3].wrapping_add(pair[1] as u64)]
}

#[inline]
fn unique_quote(spec: &OutcomeSpec, meta: &SpotMeta) -> Result<usize, OutcomeErr> {
    let q = pair_unique_quote_tokens(spec, meta);
    let err: Option<&OutcomeErr> = match &q {
        [QuoteSlot::Other(e), _] | [_, QuoteSlot::Other(e)] => Some(e),
        _ => None,
    };
    if let Some(e) = err {
        return Err(*e);
    }
    let a = match q[0] {
        QuoteSlot::Unique(v) | QuoteSlot::Many(v) => v,
        QuoteSlot::Other(e) => return Err(e),
    };
    let b = match q[1] {
        QuoteSlot::Unique(v) | QuoteSlot::Many(v) => v,
        QuoteSlot::Other(e) => return Err(e),
    };
    if a == b {
        Ok(a)
    } else {
        Err(OutcomeErr::MismatchedQuote)
    }
}

#[inline(never)]
pub fn outcome_pair_quote_and_min_available(
    user: &Cell<User>,
    outcome: u64,
    tracker: &OutcomeTracker,
    spot: &SpotClearinghouse,
) -> Result<(usize, u64), OutcomeErr> {
    let (entries, i) = {
        let k = outcome;
        tracker.outcomes.get_slice_and_index(&k)
    }
    .ok_or(OutcomeErr::UnknownOutcome)?;
    let spec = &entries[i].value;
    let quote = unique_quote(spec, &spot.meta)?;
    let [a0, a1] = pair_available([spec.tok_a, spec.tok_b], spot, user);
    Ok((quote, a0.min(a1)))
}

pub fn main() {
    black_box(
        outcome_pair_quote_and_min_available
            as fn(&Cell<User>, u64, &OutcomeTracker, &SpotClearinghouse) -> Result<(usize, u64), OutcomeErr>,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::indexmap::{Bucket, IndexMapCore};
    use std::mem::{offset_of, size_of};

    fn make_spec(tok_a: usize, tok_b: usize) -> OutcomeSpec {
        OutcomeSpec {
            _pad0: [0; 3],
            tok_a,
            _pad1: [0; 3],
            tok_b,
            _pad2: [0; 10],
        }
    }

    fn make_tracker(entries: Vec<Bucket<u64, OutcomeSpec>>) -> OutcomeTracker {
        OutcomeTracker {
            _pad0: [0; 18],
            outcomes: IndexMap {
                core: IndexMapCore {
                    entries,
                    indices: [0; 4],
                },
                k0: 0,
                k1: 0,
            },
        }
    }

    fn make_spot(raw: [u64; 8]) -> SpotClearinghouse {
        SpotClearinghouse {
            _pad0: [0; 2],
            meta: SpotMeta { raw },
        }
    }

    #[test]
    fn layout_offsets_match_node115() {
        assert_eq!(offset_of!(OutcomeTracker, outcomes), 0x90);
        assert_eq!(offset_of!(SpotClearinghouse, meta), 0x10);
        assert_eq!(offset_of!(OutcomeSpec, tok_a), 0x18);
        assert_eq!(offset_of!(OutcomeSpec, tok_b), 0x38);
        assert_eq!(size_of::<Bucket<u64, OutcomeSpec>>(), 0xa0);
        assert_eq!(offset_of!(Bucket<u64, OutcomeSpec>, value), 0x00);
        assert_eq!(offset_of!(Bucket<u64, OutcomeSpec>, key), 0x98);
        assert_eq!(size_of::<Result<(usize, u64), OutcomeErr>>(), 24);
    }

    #[test]
    fn empty_and_missing_outcome_return_unknown() {
        let user = Cell::new(User([0; 20]));
        let spot = make_spot([0; 8]);
        let empty = make_tracker(vec![]);
        assert_eq!(
            outcome_pair_quote_and_min_available(&user, 7, &empty, &spot),
            Err(OutcomeErr::UnknownOutcome)
        );
        let one = make_tracker(vec![Bucket {
            value: make_spec(10, 10),
            hash: 0,
            key: 99,
        }]);
        assert_eq!(
            outcome_pair_quote_and_min_available(&user, 7, &one, &spot),
            Err(OutcomeErr::UnknownOutcome)
        );
    }

    #[test]
    fn quote_errors_and_mismatch_propagate() {
        let user = Cell::new(User([1; 20]));
        let tracker = make_tracker(vec![Bucket {
            value: make_spec(10, 20),
            hash: 0,
            key: 42,
        }]);
        let err0 = make_spot([1, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(
            outcome_pair_quote_and_min_available(&user, 42, &tracker, &err0),
            Err(OutcomeErr::E1)
        );
        let err1 = make_spot([0, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(
            outcome_pair_quote_and_min_available(&user, 42, &tracker, &err1),
            Err(OutcomeErr::E2)
        );
        let mismatch = make_spot([0, 2, 0, 0, 0, 0, 0, 0]);
        assert_eq!(
            outcome_pair_quote_and_min_available(&user, 42, &tracker, &mismatch),
            Err(OutcomeErr::MismatchedQuote)
        );
    }

    #[test]
    fn matching_quote_returns_min_available() {
        let user = Cell::new(User([2; 20]));
        let tracker = make_tracker(vec![Bucket {
            value: make_spec(5, 5),
            hash: 0,
            key: 42,
        }]);
        let spot_a = make_spot([0, 2, 100, 40, 0, 0, 0, 0]);
        assert_eq!(
            outcome_pair_quote_and_min_available(&user, 42, &tracker, &spot_a),
            Ok((5, 45))
        );
        let spot_b = make_spot([2, 0, 10, 90, 0, 0, 0, 0]);
        assert_eq!(
            outcome_pair_quote_and_min_available(&user, 42, &tracker, &spot_b),
            Ok((5, 15))
        );
    }
}
