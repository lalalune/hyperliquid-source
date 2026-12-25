// MIT. RE-007 #3916. The projection is a layout witness, not a standalone node symbol.
use rows::L1Map;
use state::{am::Deficit, User};
use std::mem::{offset_of, size_of};

type Row = (User, Vec<Deficit>);
type Map = L1Map<User, Vec<Deficit>>;
const _: () = {
    assert!(size_of::<Map>() == 32);
    assert!(size_of::<Row>() == 48 && offset_of!(Row, 1) == 24);
    assert!(size_of::<Deficit>() == 48);
    assert!(offset_of!(Deficit, asset) == 0);
    assert!(offset_of!(Deficit, value) == 16);
    assert!(offset_of!(Deficit, user) == 24);
};

#[no_mangle]
pub fn into_deficits((_, deficits): Row) -> Vec<Deficit> {
    deficits
}

#[cfg(test)]
mod tests {
    use super::*;
    use rayon::prelude::*;

    // Model only the forward projection before the downstream sort.
    fn drain(map: Map) -> Vec<Deficit> {
        match map {
            Map::Small(ring) => ring.into_iter().flat_map(into_deficits).collect(),
            Map::Large(tree) => tree.into_iter().flat_map(into_deficits).collect(),
        }
    }

    #[test]
    fn inner_identity_and_order() {
        for n in [0u8, 64, 65] {
            // Deliberately disjoint keys distinguish forwarding from re-keying.
            // An empty vector tests iterator refill independently of scan filtering.
            let map: Map = (0..n)
                .into_par_iter()
                .rev()
                .map(|i| {
                    let items = if i == 1 {
                        vec![]
                    } else {
                        vec![
                            Deficit {
                                asset: None,
                                value: -1,
                                user: [255 - i; 20],
                            },
                            Deficit {
                                asset: Some(u64::MAX),
                                value: i64::MIN,
                                user: [255 - i; 20],
                            },
                        ]
                    };
                    ([i; 20], items)
                })
                .collect();
            assert_eq!(matches!(map, Map::Large(_)), n > 64);
            let out = drain(map);
            let expected: Vec<_> = (0..n).filter(|&i| i != 1).collect();
            assert_eq!(out.len(), expected.len() * 2);
            for (pair, i) in out.chunks_exact(2).zip(expected) {
                assert_eq!(pair[0].user, [255 - i; 20]);
                assert_eq!(pair[1].user, [255 - i; 20]);
                assert_eq!((pair[0].asset, pair[0].value), (None, -1));
                assert_eq!((pair[1].asset, pair[1].value), (Some(u64::MAX), i64::MIN));
            }
        }
    }
}
