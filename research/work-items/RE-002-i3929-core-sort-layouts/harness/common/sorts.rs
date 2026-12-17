//! Stable sorts of layout stand-ins.
use std::cmp::Ordering;
use std::hint::black_box;

/// chrono NaiveDateTime stand-in: (year-of-era word, seconds, nanoseconds).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Time(pub i32, pub u32, pub u32);
/// Two words compared second-in-memory first.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct Pair(pub u64, pub u64);
impl PartialOrd for Pair {
    fn partial_cmp(&self, o: &Self) -> Option<Ordering> { Some(self.cmp(o)) }
}
impl Ord for Pair {
    fn cmp(&self, o: &Self) -> Ordering { (self.1, self.0).cmp(&(o.1, o.0)) }
}
#[repr(C)]
pub struct RowA8(pub [u64; 14], pub Pair, pub [u64; 5]);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct HashKey(pub [u8; 32], pub u64, pub u64);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Tri { N, S(bool) }
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Inner { A, B, C, D, E, F, G, H, I, J }
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Mid { A(Inner), B, C, D, E, F, G, H, I }
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Outer { A(Mid), B, C, D, E }
#[repr(C)]
pub struct Row268(pub Outer, pub [u64; 76]);
/// f64 ordered by its encoding (copied from RE-008-node115-consensus-high-proposer-pivots).
#[derive(Clone, Copy)]
pub struct Stamp(pub f64);
impl Stamp {
    fn ordered_bits(self) -> u64 {
        let bits = self.0.to_bits();
        if bits >> 63 != 0 { !bits } else { bits | 1 << 63 }
    }
}
impl PartialEq for Stamp { fn eq(&self, o: &Self) -> bool { self.0.to_bits() == o.0.to_bits() } }
impl Eq for Stamp {}
impl PartialOrd for Stamp { fn partial_cmp(&self, o: &Self) -> Option<Ordering> { Some(self.cmp(o)) } }
impl Ord for Stamp { fn cmp(&self, o: &Self) -> Ordering { self.ordered_bits().cmp(&o.ordered_bits()) } }
/// A 32-byte hash, then a word-sized tag with spare values.
#[repr(C)]
pub struct RowB8(pub [u8; 32], pub Option<u64>, pub [u64; 17]);
/// A 0x130-byte row whose derived comparison is too large to inline.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Action(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64, pub u64);
#[inline(never)]
pub fn tri_rev(v: &mut Vec<(Tri, [u64; 3])>) {
    v.sort_by(|a, b| b.0.cmp(&a.0));
}

#[inline(never)]
pub fn tri_rev_key(v: &mut Vec<(Tri, [u64; 3])>) {
    v.sort_by_key(|a| std::cmp::Reverse(a.0));
}

#[inline(never)]
pub fn time_ref(v: &mut Vec<(&'static u64, &'static Time)>) {
    v.sort_by(|a, b| a.1.cmp(b.1));
}

#[inline(never)]
pub fn time_40(v: &mut Vec<([u64; 6], Time)>) {
    v.sort_by(|a, b| a.1.cmp(&b.1));
}

#[inline(never)]
pub fn time_40_key(v: &mut Vec<([u64; 6], Time)>) {
    v.sort_by_key(|a| a.1);
}

#[inline(never)]
pub fn u64_38(v: &mut Vec<([u64; 5], u64, u64)>) {
    v.sort_by(|a, b| a.1.cmp(&b.1));
}

#[inline(never)]
pub fn u64_38_key(v: &mut Vec<([u64; 5], u64, u64)>) {
    v.sort_by_key(|a| a.1);
}

#[inline(never)]
pub fn u64_a8(v: &mut Vec<([u64; 9], u64, [u64; 11])>) {
    v.sort_by(|a, b| a.1.cmp(&b.1));
}

#[inline(never)]
pub fn u64_a8_key(v: &mut Vec<([u64; 9], u64, [u64; 11])>) {
    v.sort_by_key(|a| a.1);
}

#[inline(never)]
pub fn pair_a8(v: &mut Vec<RowA8>) {
    v.sort_by(|a, b| a.1.cmp(&b.1));
}

#[inline(never)]
pub fn pair_a8_key(v: &mut Vec<RowA8>) {
    v.sort_by_key(|a| a.1);
}

#[inline(never)]
pub fn hash_70(v: &mut Vec<(HashKey, [u64; 8])>) {
    v.sort_by(|a, b| a.0.cmp(&b.0));
}

#[inline(never)]
pub fn hash_70_key(v: &mut Vec<(HashKey, [u64; 8])>) {
    v.sort_by_key(|a| a.0);
}

#[inline(never)]
pub fn kind_268(v: &mut Vec<Row268>) {
    v.sort_by(|a, b| a.0.cmp(&b.0));
}

#[inline(never)]
pub fn kind_268_key(v: &mut Vec<Row268>) {
    v.sort_by_key(|a| a.0);
}

#[inline(never)]
pub fn u64_e0(v: &mut Vec<([u64; 26], u64, u64)>) {
    v.sort_by(|a, b| a.1.cmp(&b.1));
}

#[inline(never)]
pub fn u64_e0_key(v: &mut Vec<([u64; 26], u64, u64)>) {
    v.sort_by_key(|a| a.1);
}

#[inline(never)]
pub fn hash_b8(v: &mut Vec<RowB8>) {
    v.sort_by(|a, b| a.0.cmp(&b.0));
}

#[inline(never)]
pub fn hash_b8_key(v: &mut Vec<RowB8>) {
    v.sort_by_key(|a| a.0);
}

#[inline(never)]
pub fn hash_b8_un(v: &mut Vec<RowB8>) {
    v.sort_unstable_by(|a, b| a.0.cmp(&b.0));
}

#[inline(never)]
pub fn hash_b8_un_key(v: &mut Vec<RowB8>) {
    v.sort_unstable_by_key(|a| a.0);
}

#[inline(never)]
pub fn fallback(v: &mut Vec<(u64, [u8; 20])>) {
    v.sort_by_key(|row| std::cmp::Reverse(*row));
}

#[inline(never)]
pub fn events(v: &mut Vec<(Stamp, Option<[u8; 20]>)>) {
    v.sort();
}

#[inline(never)]
pub fn action(v: &mut Vec<Action>) {
    v.sort();
}

#[inline(never)]
pub fn addr_3e(v: &mut Vec<([u8; 20], [u8; 42])>) {
    v.sort_by(|a, b| a.0.cmp(&b.0));
}

#[inline(never)]
pub fn addr_3e_key(v: &mut Vec<([u8; 20], [u8; 42])>) {
    v.sort_by_key(|a| a.0);
}

pub fn run() {
    black_box(tri_rev as fn(&mut Vec<(Tri, [u64; 3])>));
    black_box(tri_rev_key as fn(&mut Vec<(Tri, [u64; 3])>));
    black_box(time_ref as fn(&mut Vec<(&'static u64, &'static Time)>));
    black_box(time_40 as fn(&mut Vec<([u64; 6], Time)>));
    black_box(time_40_key as fn(&mut Vec<([u64; 6], Time)>));
    black_box(u64_38 as fn(&mut Vec<([u64; 5], u64, u64)>));
    black_box(u64_38_key as fn(&mut Vec<([u64; 5], u64, u64)>));
    black_box(u64_a8 as fn(&mut Vec<([u64; 9], u64, [u64; 11])>));
    black_box(u64_a8_key as fn(&mut Vec<([u64; 9], u64, [u64; 11])>));
    black_box(pair_a8 as fn(&mut Vec<RowA8>));
    black_box(pair_a8_key as fn(&mut Vec<RowA8>));
    black_box(hash_70 as fn(&mut Vec<(HashKey, [u64; 8])>));
    black_box(hash_70_key as fn(&mut Vec<(HashKey, [u64; 8])>));
    black_box(kind_268 as fn(&mut Vec<Row268>));
    black_box(kind_268_key as fn(&mut Vec<Row268>));
    black_box(u64_e0 as fn(&mut Vec<([u64; 26], u64, u64)>));
    black_box(u64_e0_key as fn(&mut Vec<([u64; 26], u64, u64)>));
    black_box(hash_b8 as fn(&mut Vec<RowB8>));
    black_box(hash_b8_key as fn(&mut Vec<RowB8>));
    black_box(hash_b8_un as fn(&mut Vec<RowB8>));
    black_box(hash_b8_un_key as fn(&mut Vec<RowB8>));
    black_box(fallback as fn(&mut Vec<(u64, [u8; 20])>));
    black_box(events as fn(&mut Vec<(Stamp, Option<[u8; 20]>)>));
    black_box(action as fn(&mut Vec<Action>));
    black_box(addr_3e as fn(&mut Vec<([u8; 20], [u8; 42])>));
    black_box(addr_3e_key as fn(&mut Vec<([u8; 20], [u8; 42])>));
}
