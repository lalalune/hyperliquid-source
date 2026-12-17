//! RE-002 node #115. Vec and VecDeque cleanup layout probes, MIT.
//! Owned and Complex are layout controls. Their payloads are opaque.
use std::{collections::VecDeque, hint::black_box};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[repr(transparent)]
struct Owned(u64);

impl Drop for Owned {
    #[inline(never)]
    fn drop(&mut self) {
        assert_ne!(black_box(self).0, u64::MAX);
    }
}

#[repr(C)]
struct Item<const BEFORE: usize, const AFTER: usize> {
    head: [u64; BEFORE],
    value: Owned,
    tail: [u64; AFTER],
}

#[inline(never)]
fn retain<const BEFORE: usize, const AFTER: usize>() {
    type Entry<const A: usize, const B: usize> = Item<A, B>;
    black_box(std::ptr::drop_in_place::<VecDeque<Entry<BEFORE, AFTER>>> as unsafe fn(_));
    black_box(std::ptr::drop_in_place::<Vec<Entry<BEFORE, AFTER>>> as unsafe fn(_));
    black_box(std::ptr::drop_in_place::<[Entry<BEFORE, AFTER>]> as unsafe fn(_));
    black_box(VecDeque::<Entry<BEFORE, AFTER>>::truncate as fn(&mut _, usize));
}

#[repr(C)]
struct Complex<const A: usize>(Vec<u8>, Vec<u8>, Owned, [u64; A]);

#[inline(never)]
fn mixed<T>() {
    black_box(std::ptr::drop_in_place::<VecDeque<T>> as unsafe fn(_));
    black_box(std::ptr::drop_in_place::<Vec<T>> as unsafe fn(_));
    black_box(std::ptr::drop_in_place::<(Owned, VecDeque<T>)> as unsafe fn(_));
    black_box(std::ptr::drop_in_place::<(Owned, Vec<T>)> as unsafe fn(_));
    black_box(std::ptr::drop_in_place::<(VecDeque<T>, Owned)> as unsafe fn(_));
    black_box(std::ptr::drop_in_place::<(Vec<T>, Owned)> as unsafe fn(_));
}

// The byte vectors have capacity/pointer offsets (0,8), (32,40),
// (64,72) and (88,96). The longer row adds (144,152).
#[repr(C)]
struct Four(Vec<u8>, u64, Vec<u8>, u64, Vec<u8>, Vec<u8>, [u64; 6]);

#[repr(C)]
struct Five(
    Vec<u8>,
    u64,
    Vec<u8>,
    u64,
    Vec<u8>,
    Vec<u8>,
    [u64; 4],
    Vec<u8>,
    [u64; 3],
);

#[repr(C)]
struct Payload(Owned, [u64; 8]);

#[allow(dead_code)]
enum Tail {
    Rows(Vec<[u64; 5]>, [u64; 7]),
    Member(Payload),
}

#[repr(C)]
struct Pair([u64; 4], Vec<u8>, Vec<u8>, Tail);

fn main() {
    const {
        assert!(size_of::<Four>() == 160);
        assert!(size_of::<Five>() == 192);
        assert!(size_of::<Pair>() == 160);
    }
    mixed::<Four>();
    black_box(std::ptr::drop_in_place::<Vec<Five>> as unsafe fn(_));
    black_box(std::ptr::drop_in_place::<(Owned, Vec<Five>)> as unsafe fn(_));
    black_box(std::ptr::drop_in_place::<(Vec<Five>, Owned)> as unsafe fn(_));
    mixed::<Pair>();
    // Complex forces the allocator wrapper to call a separate drop body.
    mixed::<Complex<13>>();
    mixed::<Complex<17>>();
    mixed::<Complex<5>>();
    mixed::<Item<0, 9>>();
    mixed::<Item<0, 12>>();
    mixed::<Item<0, 13>>();
    mixed::<Item<0, 19>>();
    mixed::<Item<0, 23>>();
    mixed::<Item<5, 6>>();
    mixed::<Item<4, 8>>();
    mixed::<Item<6, 8>>();
    // Vary stride and the offset of the element cleanup independently.
    retain::<0, 23>();
    retain::<8, 15>();
    retain::<0, 19>();
    retain::<0, 11>();
    retain::<2, 9>();
    retain::<5, 6>();
    retain::<4, 8>();
    retain::<6, 8>();
    retain::<2, 2>();
    retain::<0, 13>();
    retain::<0, 12>();
    retain::<0, 9>();
}
