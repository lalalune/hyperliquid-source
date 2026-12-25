// MIT. Aqav2TokenInfo rmp writer probe for node #115. Based on RE-004-node115-aqav2-vec-fields/src/main.rs: real field types for tes/trs (primitive-types H160), tea/erc (alloy Address), and a second struct Extra (build device, see README).
#![forbid(unsafe_code)]
use serde::Serialize;
use std::hint::black_box;
mod maps {
    #![forbid(unsafe_code)]
    use serde::{Serialize, Serializer};
    use std::collections::{BTreeMap, VecDeque};

    pub enum L1Map<K, V> {
        Ring(VecDeque<(K, V)>),
        Tree(BTreeMap<K, V>),
    }

    pub enum Either<L, R> {
        Left(L),
        Right(R),
    }

    impl<L: Iterator, R: Iterator<Item = L::Item>> Iterator for Either<L, R> {
        type Item = L::Item;
        fn next(&mut self) -> Option<Self::Item> {
            match self {
                Self::Left(l) => l.next(),
                Self::Right(r) => r.next(),
            }
        }
        fn size_hint(&self) -> (usize, Option<usize>) {
            match self {
                Self::Left(l) => l.size_hint(),
                Self::Right(r) => r.size_hint(),
            }
        }
    }

    pub struct Rows<I>(I);
    impl<I: Iterator> Iterator for Rows<I> {
        type Item = I::Item;
        fn next(&mut self) -> Option<Self::Item> {
            self.0.next()
        }
        fn size_hint(&self) -> (usize, Option<usize>) {
            self.0.size_hint()
        }
    }

    impl<K, V> L1Map<K, V> {
        #[inline]
        pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
            Rows(match self {
                Self::Ring(rows) => Either::Left(rows.iter().map(|(k, v)| (k, v))),
                Self::Tree(rows) => Either::Right(rows.iter()),
            })
        }
    }

    impl<K: Serialize, V: Serialize> Serialize for L1Map<K, V> {
        #[inline]
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            s.collect_seq(self.iter())
        }
    }
}
use maps::L1Map;
type Map<V> = L1Map<i32, V>;
#[derive(Serialize)]
struct History {
    s: u64,
    r: f64,
    i: u64,
    a: bool,
}
#[derive(Serialize)]
struct Info {
    tes: primitive_types::H160,
    trs: primitive_types::H160,
    tea: alloy_primitives::Address,
    erc: alloy_primitives::Address,
    ie: bool,
    wo: Map<u64>,
    ts: u64,
    h: Map<History>,
}
#[cfg(not(feature = "no-extra"))]
#[derive(Serialize)]
struct Extra {
    ab: primitive_types::H160,
    ac: primitive_types::H160,
    ad: alloy_primitives::Address,
    ae: alloy_primitives::Address,
    af: bool,
    tzz: u64,
}
#[derive(Serialize)]
struct Brief {
    wo: Map<u64>,
    h: Map<History>,
}
type Ser = rmp_serde::Serializer<Vec<u8>>;
fn main() {
    black_box(Info::serialize::<&mut Ser> as *const ());
    black_box(Brief::serialize::<&mut Ser> as *const ());
    #[cfg(not(feature = "no-extra"))]
    black_box(Extra::serialize::<&mut Ser> as *const ());
    black_box(rmp::encode::write_str::<&mut Vec<u8>> as *const ());
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rows() {
        assert_eq!(std::mem::size_of::<(i32, u64)>(), 16);
        assert_eq!(std::mem::size_of::<(i32, History)>(), 40);
        for count in [0, 1, 15, 16, 127, 128] {
            let vals = (0..count).map(|n| (n, n as u64));
            let mut ring = vals.clone().collect::<std::collections::VecDeque<_>>();
            if count > 1 {
                ring.rotate_left(1);
            }
            let tree = vals.clone().collect::<std::collections::BTreeMap<_, _>>();
            for m in [Map::Ring(ring), Map::Tree(tree)] {
                let expected = m.iter().collect::<Vec<_>>();
                assert_eq!(
                    rmp_serde::to_vec_named(&m).unwrap(),
                    rmp_serde::to_vec_named(&expected).unwrap()
                );
            }
        }
    }
    #[test]
    fn field_keys() {
        let m = Brief {
            wo: Map::Tree(Default::default()),
            h: Map::Ring(Default::default()),
        };
        assert_eq!(
            rmp_serde::to_vec_named(&m).unwrap(),
            b"\x82\xa2wo\x90\xa1h\x90"
        );
        assert_eq!(rmp_serde::to_vec(&m).unwrap(), b"\x92\x90\x90");
    }
}
