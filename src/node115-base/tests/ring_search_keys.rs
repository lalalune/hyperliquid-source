use node115_base::ring_search::search;
use std::collections::VecDeque;

#[test]
fn signed_and_byte_array_keys_across_every_split() {
    fn check<K: Ord + Copy, V: Clone>(ordered: &[K], value: V) {
        let keys: Vec<_> = ordered.iter().skip(1).step_by(2).copied().collect();
        for split in 0..keys.len() {
            let mut rows: VecDeque<_> = keys.iter().map(|&k| (k, value.clone())).collect();
            for _ in 0..split {
                let row = rows.pop_front().unwrap();
                rows.push_back(row);
            }
            for (row, key) in rows.iter_mut().zip(&keys) {
                row.0 = *key;
            }
            for (i, needle) in ordered.iter().enumerate() {
                assert_eq!(search(&rows, needle), if i % 2 == 1 { Ok(i / 2) } else { Err(i / 2) });
            }
        }
    }
    check(&[i64::MIN, i64::MIN + 1, -2, -1, 0, 1, i64::MAX - 2, i64::MAX - 1, i64::MAX], [0_u64; 16]);
    let bytes = [
        [0, 0, 0, 0], [0, 0, 0, 1], [0, 0, 1, 0],
        [0, 1, 0, 0], [1, 0, 0, 0], [1, 0, 0, 1],
        [127, 255, 255, 255], [128, 0, 0, 0], [255; 4],
    ];
    check(&bytes, [0_u32; 3]);
    check(&bytes, [0_u64; 4]);
}

