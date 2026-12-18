mod base;
use base::{Detail, Map, Row, Value};

fn row(i: u8, version: u8) -> Row {
    let mut k = [3; 20];
    k[19] = i;
    let detail = Detail([0; 4], vec![version, i], [0; 11]);
    (k, Value(vec![detail], [version as u64; 11]))
}

#[test]
fn duplicates_and_storage() {
    for count in [0, 1, 2, 19, 20, 21, 63, 64, 65, 66] {
        for rounds in 1..=3 {
            let rows = (0..rounds)
                .flat_map(|version| (0..count).rev().map(move |i| row(i, version)))
                .collect();
            let result: Vec<Row> = match base::upstream(rows) {
                Map::Small(q) => {
                    assert!(count <= 64);
                    q.into_iter().collect()
                }
                Map::Large(b) => {
                    assert!(count > 64);
                    b.into_iter().collect()
                }
            };
            assert_eq!(result.len(), count as usize);
            for (i, (k, value)) in result.into_iter().enumerate() {
                assert_eq!(k[19], i as u8);
                assert_eq!(value.0[0].1, [rounds - 1, i as u8]);
                assert_eq!(value.1, [(rounds - 1) as u64; 11]);
            }
        }
    }
}

#[test]
fn compact_before_cutoff() {
    let mut input: Vec<_> = (0..64).map(|i| row(i, 0)).collect();
    input.push(row(0, 1));
    let Map::Small(q) = base::upstream(input) else {
        panic!()
    };
    assert_eq!(q.len(), 64);
    assert_eq!(q[0].1.0[0].1, [1, 0]);
}
