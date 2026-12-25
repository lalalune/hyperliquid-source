use serde::Serialize;
#[path = "l1_map.rs"]
mod maps;
use maps::L1Map;
include!("../../research/work-items/RE-004-fees-users-map/key.rs");
#[derive(Serialize)]
struct User(Key);
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    std::hint::black_box(code as fn(&L1Map<String, User>));
    std::hint::black_box(aux as fn(&[(&User, &String)]));
}
#[inline(never)]
fn code(v: &L1Map<String, User>) {
    std::hint::black_box(rmp_serde::to_vec(v).unwrap());
}
#[inline(never)]
fn aux(v: &[(&User, &String)]) {
    let mut w = rmp_serde::Serializer::new(Vec::new());
    v.serialize(&mut w).unwrap();
    std::hint::black_box(w.into_inner());
    std::hint::black_box(rmp_serde::to_vec(v).unwrap());
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, VecDeque};

    fn entry(i: u8) -> (String, User) {
        (format!("c{i:02}"), User(Key([i; 20])))
    }

    #[test]
    fn iterator_layout() {
        let map = L1Map::Small(VecDeque::from([entry(1), entry(2)]));
        assert_eq!(std::mem::size_of_val(&map.iter()), 72);
        let mut it = map.iter();
        let (a, b) = it.next().unwrap();
        let (c, _) = it.next().unwrap();
        assert_eq!(b as *const User as usize - a as *const String as usize, 24);
        assert_eq!(
            c as *const String as usize - a as *const String as usize,
            48
        );
    }

    #[test]
    fn sequence_boundary_and_wrap() {
        for n in 0..=16 {
            let mut ring = VecDeque::with_capacity(16);
            ring.extend((0..12).map(entry));
            ring.pop_front();
            ring.truncate(0);
            ring.extend((0..n).map(entry));
            if n == 16 {
                let (front, back) = ring.as_slices();
                assert!(!front.is_empty() && !back.is_empty());
            }
            let tree: BTreeMap<_, _> = (0..n).rev().map(entry).collect();
            let mut expected = if n < 16 {
                vec![0x90 + n]
            } else {
                vec![0xdc, 0, n]
            };
            for i in 0..n {
                expected.extend_from_slice(b"\x92\xa3");
                expected.extend_from_slice(format!("c{i:02}").as_bytes());
                expected.extend_from_slice(b"\xd9\x2a0x");
                expected.extend_from_slice(format!("{i:02x}").repeat(20).as_bytes());
            }
            for map in [L1Map::Small(ring), L1Map::Large(tree)] {
                let len = usize::from(n);
                assert_eq!(map.iter().size_hint(), (len, Some(len)));
                assert_eq!(rmp_serde::to_vec(&map).unwrap(), expected);
            }
        }
    }
}
