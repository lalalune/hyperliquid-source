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
    std::hint::black_box(code as fn(&L1Map<User, Referrer>));
    std::hint::black_box(aux as fn(&[(&User, &String)]));
}
#[inline(never)]
fn code(v: &L1Map<User, Referrer>) {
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
    impl PartialEq for User {
        fn eq(&self, other: &Self) -> bool {
            self.cmp(other).is_eq()
        }
    }
    impl Eq for User {}
    impl Ord for User {
        fn cmp(&self, other: &Self) -> std::cmp::Ordering {
            self.0 .0.cmp(&other.0 .0)
        }
    }
    impl PartialOrd for User {
        fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
            Some(self.cmp(other))
        }
    }

    fn entry(i: u8) -> (User, Referrer) {
        (
            User(Key([i; 20])),
            Referrer {
                c: String::new(),
                n: i as u64,
                s: L1Map::default(),
                b: 0,
                n_per_bucket: 0,
            },
        )
    }
    #[test]
    fn offsets() {
        let map = L1Map::Small([entry(1), entry(2)].into());
        assert_eq!(std::mem::size_of_val(&map.iter()), 72);
        let mut it = map.iter();
        let (a, b) = it.next().unwrap();
        let (c, _) = it.next().unwrap();
        assert_eq!(
            b as *const Referrer as usize - a as *const User as usize,
            24
        );
        assert_eq!(c as *const User as usize - a as *const User as usize, 104);
    }

    #[test]
    fn sequence() {
        for n in 0..=16 {
            let mut expected = if n < 16 {
                vec![0x90 + n]
            } else {
                vec![0xdc, 0, n]
            };
            for i in 0..n {
                expected.extend_from_slice(b"\x92\xd9\x2a0x");
                expected.extend_from_slice(format!("{i:02x}").repeat(20).as_bytes());
                if i == 0 {
                    expected.push(0x90);
                } else {
                    expected.extend_from_slice(&[0x91, i]);
                }
            }
            let ring = L1Map::Small((0..n).map(entry).collect());
            let tree = L1Map::Large((0..n).rev().map(entry).collect());
            for map in [ring, tree] {
                assert_eq!(map.iter().size_hint(), (n as usize, Some(n as usize)));
                assert_eq!(rmp_serde::to_vec(&map).unwrap(), expected);
            }
        }
    }
}
