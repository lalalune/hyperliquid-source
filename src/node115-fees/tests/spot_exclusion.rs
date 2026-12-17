use node115_fees::{
    spot_books::Book,
    spot_exclusion::{Exclusions, InvalidNode},
    spot_routes::SpotRoutes,
};

fn node(keys: &[u64]) -> [u8; 128] {
    let mut bytes = [0; 128];
    bytes[98..100].copy_from_slice(&(keys.len() as u16).to_le_bytes());
    for (slot, key) in bytes[8..96].chunks_exact_mut(8).zip(keys) {
        slot.copy_from_slice(&key.to_le_bytes());
    }
    bytes
}

#[test]
fn paths() {
    let high = 1u64 << 63;
    for mode in 0..4 {
        let split = if mode == 3 { 12 } else { high };
        let mut root = if mode >= 2 {
            node(&[split, split + 12])
        } else {
            node(&(1..23).step_by(2).collect::<Vec<_>>())
        };
        let children =
            [split - 11, split + 1, split + 13].map(|k| node(&(k..k + 11).collect::<Vec<_>>()));
        for i in 0..3 {
            root[104 + i * 8] = 2 + i as u8;
        }
        let tree = Exclusions {
            root: u64::from(mode != 0),
            height: u64::from(mode >= 2),
            resolve: &|id| match id {
                1 => Some(&root),
                2..=4 => Some(&children[id as usize - 2]),
                _ => None,
            },
        };
        for k in (0..39).chain(high - 13..high + 27).chain([u64::MAX]) {
            let hit = tree.contains(k).unwrap();
            if mode == 3 && (1..39).contains(&k) {
                let mut pairs = [[0; 32]; 2];
                pairs[0][0] = k as u8;
                pairs[1][0] = 39;
                let mut lists: [&[u64]; 40] = [&[]; 40];
                lists[k as usize] = &[0];
                lists[39] = &[1];
                let routes = SpotRoutes {
                    pairs: &pairs,
                    lists: &lists,
                    first: &[],
                    second: &[],
                    records: &[],
                    metadata: &[[0; 344]; 40],
                };
                let books = [200, 99_999_900].map(|stored| Book {
                    stored,
                    keys: [0; 2],
                });
                let mut calls = 0;
                let price = tree
                    .price(&routes, 0, &books, |token| {
                        assert_eq!(token, k);
                        calls += 1;
                        Some([k, 39])
                    })
                    .unwrap();
                assert_eq!((calls, price), if hit { (0, 200) } else { (1, 150) });
            }
            println!("T {mode} {k} {}", u8::from(!hit));
        }
    }
}

#[test]
fn corrupt() {
    let mut root = node(&[7]);
    let check = |data: &[u8], key| {
        Exclusions {
            root: 1,
            height: 1,
            resolve: &|_| Some(data),
        }
        .contains(key)
    };
    assert_eq!(check(&root[..100], 7), Ok(true));
    assert_eq!(check(&root[..100], 8), Err(InvalidNode(1)));
    assert_eq!(check(&root, 6), Err(InvalidNode(1)));
    root[98] = 12;
    assert_eq!(check(&root, 7), Err(InvalidNode(1)));
}
