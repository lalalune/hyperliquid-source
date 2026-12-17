//! Clean-room #115 reconstruction of 8 previously uncompared first-party
//! `l1-shared` (`#3914`, 7 FDEs) + `action-wire` (`#3912`, 1 twin FDE) drop
//! and comparison FDEs (`+583 B`, 3 newly 100.00% raw-equal):
//! - `0x4dfa750`, `0x51c6bc0` (2 x 52 B, `l1-shared`, 100% raw-equal): `drop_in_place::<PairStrVec16>`
//! - `0x5b16d00` (66 B, `l1-shared`): `drop_in_place::<PairDrop240>`
//! - `0x38f7430` (70 B, `l1-shared`), `0x3d0aa30` (70 B, `action-wire`): `drop_in_place::<Err70>`
//! - `0x532fe30` (74 B, `l1-shared`): `<StrSub as PartialEq>::eq`
//! - `0x532ee30` (94 B, `l1-shared`): `<StrSub as Ord>::cmp`
//! - `0x5429c60` (105 B, `l1-shared`, 100% raw-equal): `<OptStrU64U8 as PartialEq>::eq`
//!
//! Target binary: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
//! `#![forbid(unsafe_code)]`; offline-locked with `tikv-jemallocator = "=0.6.0"`.

#![forbid(unsafe_code)]
#![allow(dead_code)]

use std::any::Any;
use std::cmp::Ordering;
use std::hint::black_box;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static ALLOCATOR: Jemalloc = Jemalloc;

#[repr(C)]
pub struct PairStrVec16 {
    pub label: String,
    pub entries: Vec<[u8; 16]>,
}

struct DropLeaf<const N: usize>([u8; N]);
impl<const N: usize> Drop for DropLeaf<N> {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!("unwind");
        }
        black_box(&mut self.0);
    }
}

#[repr(C)]
struct PairDrop240 {
    first: DropLeaf<240>,
    second: DropLeaf<8>,
}

struct DropPtr(u64);
impl Drop for DropPtr {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(self.0);
    }
}

enum Err70 {
    Io(u64, DropPtr),
    U1,
    U2,
    U3,
    Msg(String),
}

#[derive(Eq)]
struct SubEqOrd([u64; 4]);
impl PartialEq for SubEqOrd {
    #[inline(never)]
    fn eq(&self, other: &Self) -> bool {
        black_box((self.0, other.0));
        black_box(true)
    }
}
impl Ord for SubEqOrd {
    #[inline(never)]
    fn cmp(&self, other: &Self) -> Ordering {
        black_box((self.0, other.0));
        black_box(Ordering::Equal)
    }
}
impl PartialOrd for SubEqOrd {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[repr(C)]
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct StrSub {
    name: String,
    sub: SubEqOrd,
}

#[inline(never)]
pub fn eq_str_sub(a: &StrSub, b: &StrSub) -> bool {
    a == b
}

#[inline(never)]
pub fn cmp_str_sub(a: &StrSub, b: &StrSub) -> Ordering {
    a.cmp(b)
}

#[derive(PartialEq, Eq)]
pub struct OptStrU64U8 {
    pub flag: u8,
    pub value: u64,
    pub name: Option<String>,
}

#[inline(never)]
pub fn eq_opt_str_u64_u8(a: &OptStrU64U8, b: &OptStrU64U8) -> bool {
    a == b
}

#[inline(never)]
fn emit_drop<T: 'static>(x: T) {
    let b: Box<dyn Any> = Box::new(x);
    black_box(b);
}

fn main() {
    emit_drop(PairStrVec16 {
        label: String::new(),
        entries: Vec::new(),
    });
    emit_drop(PairDrop240 {
        first: DropLeaf([0; 240]),
        second: DropLeaf([0; 8]),
    });
    emit_drop(Err70::U1);
    black_box(eq_str_sub as *const ());
    black_box(cmp_str_sub as *const ());
    black_box(eq_opt_str_u64_u8 as *const ());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn type_layouts_and_comparisons_match_node115() {
        assert_eq!(std::mem::size_of::<PairStrVec16>(), 48);
        assert_eq!(std::mem::size_of::<PairDrop240>(), 248);
        assert_eq!(std::mem::size_of::<Err70>(), 24);
        assert_eq!(std::mem::size_of::<StrSub>(), 56);
        assert_eq!(std::mem::size_of::<OptStrU64U8>(), 40);

        let a = OptStrU64U8 {
            flag: 1,
            value: 42,
            name: Some("hl115".to_string()),
        };
        let b = OptStrU64U8 {
            flag: 1,
            value: 42,
            name: Some("hl115".to_string()),
        };
        let c = OptStrU64U8 {
            flag: 1,
            value: 42,
            name: None,
        };
        assert!(eq_opt_str_u64_u8(&a, &b));
        assert!(!eq_opt_str_u64_u8(&a, &c));
    }

    #[test]
    fn string_sub_eq_and_ord_delegate_on_equal_prefix() {
        let x = StrSub {
            name: "alpha".to_string(),
            sub: SubEqOrd([1, 2, 3, 4]),
        };
        let y = StrSub {
            name: "beta".to_string(),
            sub: SubEqOrd([1, 2, 3, 4]),
        };
        assert!(!eq_str_sub(&x, &y));
        assert_eq!(cmp_str_sub(&x, &y), Ordering::Less);
        assert!(eq_str_sub(&x, &x));
        assert_eq!(cmp_str_sub(&x, &x), Ordering::Equal);
    }
}
