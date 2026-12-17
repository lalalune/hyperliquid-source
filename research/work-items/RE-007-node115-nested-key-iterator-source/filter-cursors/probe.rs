use node115_oracle_nested_keys::{FilterCursor, Map, filtered_keys};

fn map<K: Ord, V>(tree: bool, rows: impl IntoIterator<Item = (K, V)>) -> Map<K, V> {
    if tree {
        Map::Tree(rows.into_iter().collect())
    } else {
        Map::Ring(rows.into_iter().collect())
    }
}

fn main() {
    for mask in 0..16 {
        for mode in 0..4 {
            let rows = |bit: i32| {
                map(
                    mask & bit != 0,
                    [
                        (0, 0),
                        (1, 1),
                        (2, 2),
                        (3, 1u64 << 63),
                        (u64::MAX, u64::MAX),
                    ],
                )
            };
            let active = rows(1);
            let outer = map(mask & 2 != 0, [([2; 20], rows(4)), ([3; 20], rows(4))]);
            let extra = rows(8);
            let [a, b, c] = [[1, 2, 0], [0, 0, 0], [1 << 63, u64::MAX, 1], [4, 4, 4]][mode];
            let mut it = filtered_keys(
                Some(FilterCursor {
                    address: [1; 20],
                    rows: &active,
                    wanted: a,
                }),
                &outer,
                b,
                Some(FilterCursor {
                    address: [4; 20],
                    rows: &extra,
                    wanted: c,
                }),
            );
            for pair in it.by_ref() {
                for byte in pair.address {
                    print!("{byte:02x}");
                }
                print!("/{} ", pair.key);
            }
            assert_eq!(it.next(), None);
            println!("end end");
        }
    }
}
