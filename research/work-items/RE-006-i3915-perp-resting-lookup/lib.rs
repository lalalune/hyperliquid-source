//! Node #115 resting-order lookup adapted from the MIT RE-006 orderref model.
#![forbid(unsafe_code)]
#[cfg(not(test))]
use core::hint::black_box;
use core::num::NonZeroU64;

/// Error envelope (0x70 B, `Ok` niche at tag 0x1a2); its drop glue is large enough to stay
/// out of line, like the target's (0x2c94f00).
#[repr(u16)]
pub enum L1Err {
    Pad([u128; 6]) = 0,
    V1([u64; 1], String, Vec<String>) = 1,
    V2([u64; 2], String, Vec<String>) = 2,
    V3([u64; 3], String, Vec<String>) = 3,
    V4([u64; 4], String, Vec<String>) = 4,
    V5([u64; 5], String, Vec<String>) = 5,
    V6([u64; 0], String, Vec<String>) = 6,
    V7([u64; 1], String, Vec<String>) = 7,
    V8([u64; 2], String, Vec<String>) = 8,
    V9([u64; 3], String, Vec<String>) = 9,
    V10([u64; 4], String, Vec<String>) = 10,
    Last = 0x1a1,
}

const _: [(); 0x70] = [(); core::mem::size_of::<Result<NonZeroU64, L1Err>>()];

#[repr(C)]
pub struct Bucket {
    pub hash: u64,
    pub key: u64,
    pub value: usize,
}

#[repr(C)]
pub struct Core {
    pub entries: Vec<Bucket>,
    pub indices: [u64; 4],
}

impl Core {
    /// Linear reference search for the hashed lookup (target 0x26f5c10).
    #[inline(never)]
    pub fn find(&self, hash: u64, key: &u64) -> Option<usize> {
        self.entries
            .iter()
            .position(|row| row.hash == hash && row.key == *key)
    }

    #[inline]
    pub fn get_index_of(&self, key: &u64) -> Option<usize> {
        match self.entries.as_slice() {
            [] => None,
            [x] => (*key == x.key).then_some(0),
            _ => {
                let hash = key.wrapping_mul(0xf1357aea2e62a9c5).rotate_left(20);
                self.find(hash, key)
            }
        }
    }

    #[inline]
    pub fn get(&self, key: &u64) -> Option<&usize> {
        let i = self.get_index_of(key)?;
        Some(&self.entries[i].value)
    }
}

/// Slab slot (0x110 B); tag 2 marks a vacant slot.
#[repr(C)]
pub struct Slot {
    pub tag: u32,
    _p0: [u8; 0xb0 - 4],
    pub limit_px: u64,
    _p1: [u8; 0xe0 - 0xb8],
    pub sz: u64,
    _p2: [u8; 0xf8 - 0xe8],
    pub user: [u8; 20],
    _p3: [u8; 4],
}

/// Perpetual `Book` (0x120 B): oid index at +0, order slab at +0x80.
#[repr(C)]
pub struct Book {
    pub oids: Core,
    _p0: [u8; 0x80 - 0x38],
    pub slab: Vec<Slot>,
    _p1: [u8; 0x120 - 0x98],
}

#[repr(C)]
pub struct Dex {
    books: Vec<Book>,
    reserved: [u8; 0x200 - 24],
}

#[repr(C)]
pub struct ExM {
    reserved: [u8; 0x3ac0],
    dexes: Vec<Dex>,
}

// Only the valid-index path of 0x276e000 is modeled.
#[inline(never)]
pub fn perp_book(idx: usize, ex: &ExM) -> &Book {
    &ex.dexes[idx / 10000].books[idx % 10000]
}

/// Second user of the `L1Err` drop glue in this codegen unit, so that the glue
/// (target 0x2c94f00) stays out of line as in the many-caller target crate.
#[inline(never)]
pub fn discard(r: Result<NonZeroU64, L1Err>) -> bool {
    r.is_ok()
}

/// Callee placeholder (target 0x2bc0050).
#[inline(never)]
#[cfg(not(test))]
pub fn act(flag: u32, idx: usize, px: u64, sz: u64, ex: &ExM) -> Result<NonZeroU64, L1Err> {
    black_box((flag, idx, px, sz, ex));
    black_box(Err(L1Err::Last))
}

#[inline(never)]
pub fn perp_order_ref(
    ex: &ExM,
    flag: u32,
    idx: usize,
    user: &[u8; 20],
    oid: u64,
) -> Option<NonZeroU64> {
    let book = perp_book(idx, ex);
    let si = {
        let k = oid;
        *book.oids.get(&k)?
    };
    let slot = book.slab.get(si)?;
    if slot.tag == 2 || slot.user != *user {
        return None;
    }
    match act(flag, idx, slot.limit_px, slot.sz, ex) {
        Ok(v) => Some(v),
        Err(e) => {
            drop(e);
            None
        }
    }
}
#[cfg(test)]
fn act(flag: u32, idx: usize, px: u64, sz: u64, _: &ExM) -> Result<NonZeroU64, L1Err> {
    assert_eq!((idx, px, sz), (10_001, 23, 7));
    match flag {
        42 => Ok(NonZeroU64::new(37).unwrap()),
        43 => Err(L1Err::V1(
            [1],
            String::from("failed"),
            vec![String::from("calculation")],
        )),
        _ => panic!("unexpected calculation"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const USER: [u8; 20] = [9; 20];

    fn row(key: u64, value: usize) -> Bucket {
        Bucket {
            hash: key.wrapping_mul(0xf1357aea2e62a9c5).rotate_left(20),
            key,
            value,
        }
    }

    fn fixture(entries: Vec<Bucket>, tag: u32) -> ExM {
        let slot = Slot {
            tag,
            _p0: [0; 172],
            limit_px: 23,
            _p1: [0; 40],
            sz: 7,
            _p2: [0; 16],
            user: USER,
            _p3: [0; 4],
        };
        let book = |entries, slab| Book {
            oids: Core {
                entries,
                indices: [0; 4],
            },
            _p0: [0; 72],
            slab,
            _p1: [0; 136],
        };
        let dex = |books| Dex {
            books,
            reserved: [0; 488],
        };
        ExM {
            reserved: [0; 0x3ac0],
            dexes: vec![
                dex(vec![]),
                dex(vec![book(vec![], vec![]), book(entries, vec![slot])]),
            ],
        }
    }

    #[test]
    fn layout() {
        use core::mem::{offset_of, size_of};
        assert_eq!(size_of::<Slot>(), 0x110);
        assert_eq!(size_of::<Book>(), 0x120);
        assert_eq!(size_of::<Dex>(), 0x200);
        assert_eq!(offset_of!(Slot, user), 0xf8);
        assert_eq!(offset_of!(Book, slab), 0x80);
        assert_eq!(offset_of!(Slot, limit_px), 0xb0);
        assert_eq!(offset_of!(Slot, sz), 0xe0);
    }

    #[test]
    fn vacant_or_missing_never_calls_calculation() {
        for (rows, tag) in [
            (vec![], 0),
            (vec![row(2, 0)], 0),
            (vec![row(1, 1)], 0),
            (vec![row(1, usize::MAX)], 1),
            (vec![row(1, 0)], 2),
            (vec![row(2, 0), row(3, 0)], 1),
        ] {
            assert_eq!(
                perp_order_ref(&fixture(rows, tag), 0, 10001, &USER, 1),
                None
            );
        }
    }

    #[test]
    fn every_owner_byte_matters() {
        let ex = fixture(vec![row(1, 0)], 0);
        for i in 0..20 {
            let mut other = USER;
            other[i] ^= 1;
            assert_eq!(perp_order_ref(&ex, 0, 10001, &other, 1), None);
        }
    }

    #[test]
    fn single_and_multi_entry_forward_and_reduce() {
        for rows in [vec![row(u64::MAX, 0)], vec![row(2, 1), row(u64::MAX, 0)]] {
            let ex = fixture(rows, 1);
            let lookup = |flag| perp_order_ref(&ex, flag, 10001, &USER, u64::MAX);
            assert_eq!(lookup(42), NonZeroU64::new(37));
            assert_eq!(lookup(43), None);
        }
    }
}
