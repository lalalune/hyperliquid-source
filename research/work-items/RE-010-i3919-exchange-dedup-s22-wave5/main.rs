#![forbid(unsafe_code)]

use std::hint::black_box;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static ALLOC: Jemalloc = Jemalloc;

/// Clean-room reconstruction of the 32-byte value paired with a `u64` key in
/// node #115 `exchange` `.text` FDEs `0x2319fe0` (384 B) and `0x5b2e5b0` (384 B).
#[repr(C)]
#[derive(Debug, PartialEq, Eq)]
pub struct Val32 {
    pub tag: u64,
    pub payload: String,
}

/// Clean-room reconstruction of the 22-byte (`0x16`, align 1) exchange record cloned in
/// node #115 `.text` FDEs `0x5b48af0` (189 B) and `0x2321e30` (158 B).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct S22 {
    pub a: Option<bool>,
    pub b: Option<bool>,
    pub c: [u8; 20],
}

/// Last-wins adjacent deduplication by `u64` key (swaps later value into the kept slot
/// before `Vec::dedup_by` drops the overwritten earlier `String`).
#[inline(never)]
pub fn dedup_last_wins(v: &mut Vec<(u64, Val32)>) {
    v.dedup_by(|a, b| {
        if a.0 == b.0 {
            std::mem::swap(&mut a.1, &mut b.1);
            true
        } else {
            false
        }
    });
}

#[inline(never)]
pub fn clone_vec_s22(v: &Vec<S22>) -> Vec<S22> {
    v.clone()
}

fn main() {
    black_box(dedup_last_wins as fn(&mut Vec<(u64, Val32)>));
    black_box(clone_vec_s22 as fn(&Vec<S22>) -> Vec<S22>);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{align_of, size_of};

    #[test]
    fn layouts_match_node115_extents() {
        assert_eq!(size_of::<Val32>(), 32);
        assert_eq!(size_of::<(u64, Val32)>(), 40);
        assert_eq!(size_of::<S22>(), 22);
        assert_eq!(align_of::<S22>(), 1);
    }

    #[test]
    fn dedup_last_wins_keeps_latest_value_per_adjacent_run() {
        let mut rows = vec![
            (1, Val32 { tag: 10, payload: "first".to_owned() }),
            (1, Val32 { tag: 20, payload: "second".to_owned() }),
            (1, Val32 { tag: 30, payload: "third".to_owned() }),
            (2, Val32 { tag: 40, payload: "solo".to_owned() }),
            (3, Val32 { tag: 50, payload: String::new() }),
            (3, Val32 { tag: 60, payload: "last".to_owned() }),
        ];
        dedup_last_wins(&mut rows);
        assert_eq!(
            rows,
            vec![
                (1, Val32 { tag: 30, payload: "third".to_owned() }),
                (2, Val32 { tag: 40, payload: "solo".to_owned() }),
                (3, Val32 { tag: 60, payload: "last".to_owned() }),
            ]
        );
    }

    #[test]
    fn clone_vec_s22_preserves_empty_and_populated_elements() {
        let empty: Vec<S22> = Vec::new();
        assert_eq!(clone_vec_s22(&empty), empty);
        let src = vec![
            S22 { a: None, b: Some(true), c: [0xaa; 20] },
            S22 { a: Some(false), b: None, c: [0x55; 20] },
        ];
        assert_eq!(clone_vec_s22(&src), src);
    }
}
