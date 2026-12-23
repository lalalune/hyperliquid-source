#![forbid(unsafe_code)]
//! Project the pair index from a wire number and valid spot metadata.
//! Only accessed fields are named. Padding represents unknown data.
use std::hint::black_box;

#[path = "../RE-004-i3908-b19-wire-asset-and-scaled-product/harness/l1/src/err.rs"]
pub mod err;
use err::L1Err;
#[path = "l1/src/spot_meta.rs"]
mod spot_meta;

#[repr(C)]
pub struct Token {
    prefix: [usize; 10],
    spots: Vec<usize>,
    suffix: [usize; 30],
}

#[repr(C)]
#[repr(align(16))]
pub struct Outcome {
    prefix: [usize; 3],
    sides: [[u8; 32]; 2],
    suffix: [usize; 7],
}
#[repr(C)]
pub struct SpotMeta {
    spots: Vec<[usize; 4]>,
    tokens: Vec<Token>,
    gap: [usize; 3],
    membership: Classes,
}

#[inline(never)]
pub fn lookup(id: usize, m: &SpotMeta) -> Option<usize> {
    if id < 100_000_000 {
        let classes = &m.membership;
        let row = m.spots.get(id)?;
        return (class_token(classes, row[0]) == TokenClass::Unclassified).then_some(id);
    }
    // Outcome numbers encode a decimal key followed by a side digit.
    let n = id - 100_000_000;
    let side = match n % 10 {
        0 => 0usize,
        1 => 32usize,
        _ => return None,
    };
    let key = n / 10;
    // The first miss constructs the error consumed by ok(). The
    // second lookup returns the bucket containing the side records.
    let key = m.membership.validate(key).ok()?;
    let o = m.membership.get(key)?;
    let token = usize::from_ne_bytes(o.sides.as_flattened()[side..side + 8].try_into().unwrap());
    let t = m.token(token);
    (t.spots.len() == 1).then(|| t.spots[0])
}
use indexmap::IndexMap;
use std::collections::BTreeSet;
type ByToken = IndexMap<usize, usize>;
type ByIndex = IndexMap<usize, Outcome>;
#[repr(C)]
pub struct Classes {
    pub by_token: ByToken,
    pub skip: [u8; 0x90 - std::mem::size_of::<ByToken>()],
    pub by_index: ByIndex,
    pub skip2: [u8; 0x1b8 - 0x90 - std::mem::size_of::<ByIndex>()],
    pub fixed: BTreeSet<usize>,
}
#[path = "../../../src/action-dispatch/src/spot_classes.rs"]
mod classes;
use classes::*;
impl Classes {
    #[inline]
    fn resolve(&self, token: usize) -> TokenClass {
        token_class(
            token,
            &self.fixed,
            |key| self.by_token.get(key).copied(),
            |index| self.by_index.get(index).is_some(),
        )
    }
}
#[inline(never)]
pub fn class_token(c: &Classes, i: usize) -> TokenClass {
    c.resolve(i)
}

impl Classes {
    #[inline]
    fn get(&self, k: usize) -> Option<&Outcome> {
        self.by_index.get(&k)
    }
    #[inline]
    fn validate(&self, k: usize) -> Result<usize, L1Err> {
        if self.by_index.contains_key(&k) {
            Ok(k)
        } else {
            Err(L1Err::UnknownOutcome)
        }
    }
}
#[inline(never)]
pub fn anchor_all() {
    err::anchor();
    black_box(lookup as fn(usize, &SpotMeta) -> Option<usize>);
}
// Additional instantiations keep generic map operations and the
// error destructor available across codegen units.
pub mod use_maps {
    // A second key width keeps the shared byte writer generic over length.
    pub fn insert_short(m: &mut IndexMap<u32, usize>, key: u32) {
        black_box(m.get(&key));
        m.insert(key, 0);
    }

    use super::*;
    #[inline(never)]
    pub fn insert(a: &mut ByToken, b: &mut ByIndex, i: usize, y: Outcome) {
        a.insert(i, i);
        b.insert(i, y);
        black_box(a.get(&i));
        black_box(b.get(&i));
    }
}
#[inline(never)]
pub fn drop_result(r: Result<(), L1Err>) {
    drop(r)
}
#[inline(never)]
pub fn drop_others(a: L1Err, b: L1Err, c: L1Err) {
    drop((a, b, c))
}

#[cfg(test)]
mod tests {
    use super::*;
    const BASE: usize = 100_000_000;
    fn sample() -> SpotMeta {
        SpotMeta {
            spots: vec![[9, 0, 0, 0], [8, 0, 0, 0]],
            tokens: (0..2)
                .map(|k| Token {
                    prefix: [0; 10],
                    spots: vec![71 + k],
                    suffix: [0; 30],
                })
                .collect(),
            gap: [0; 3],
            membership: Classes {
                by_token: Default::default(),
                skip: [0; 0x90 - std::mem::size_of::<ByToken>()],
                by_index: Default::default(),
                skip2: [0; 0x128 - std::mem::size_of::<ByIndex>()],
                fixed: Default::default(),
            },
        }
    }
    fn row() -> Outcome {
        let mut sides = [[0u8; 32]; 2];
        sides[1][..8].copy_from_slice(&1usize.to_ne_bytes());
        Outcome {
            prefix: [0; 3],
            sides,
            suffix: [0; 7],
        }
    }
    #[test]
    fn direct() {
        let mut m = sample();
        assert_eq!(lookup(0, &m), Some(0));
        assert_eq!(lookup(1, &m), Some(1));
        assert_eq!(lookup(2, &m), None);
        assert_eq!(lookup(BASE - 1, &m), None);
        m.membership.fixed.insert(9);
        assert_eq!(lookup(0, &m), None);
        m.membership.by_token.insert(8, 7);
        assert_eq!(lookup(1, &m), None);
        m.membership.by_index.insert(7, row());
        assert_eq!(lookup(1, &m), None);
    }
    #[test]
    fn namespace() {
        let mut m = sample();
        assert_eq!(lookup(BASE, &m), None);
        for k in [0, 7, 11] {
            m.membership.by_index.insert(k, row());
            let id = BASE + 10 * k;
            assert_eq!(lookup(id, &m), Some(71));
            assert_eq!(lookup(id + 1, &m), Some(72));
            for digit in 2..10 {
                assert_eq!(lookup(id + digit, &m), None);
            }
            assert_eq!(lookup(id + 10, &m), None);
        }
        assert_eq!(lookup(usize::MAX, &m), None);
    }
    #[test]
    fn only_one() {
        let mut m = sample();
        m.membership.by_index.insert(0, row());
        m.tokens[0].spots.clear();
        assert_eq!(lookup(BASE, &m), None);
        m.tokens[0].spots.push(usize::MAX);
        assert_eq!(lookup(BASE, &m), Some(usize::MAX));
        m.tokens[0].spots.push(5);
        assert_eq!(lookup(BASE, &m), None);
        assert_eq!(lookup(BASE + 1, &m), Some(72));
    }
    #[test]
    #[should_panic(expected = "Option::unwrap()")]
    fn bad_token() {
        let mut m = sample();
        m.membership.by_index.insert(0, row());
        m.tokens.pop();
        lookup(BASE + 1, &m);
    }
}
