#![forbid(unsafe_code)]

#[path = "search.rs"]
mod search;

use std::collections::VecDeque;

fn ring<K: Copy, V: Copy>(
    keys: &[K],
    capacity: usize,
    head: usize,
    seed: (K, V),
) -> VecDeque<(K, V)> {
    let mut rows = VecDeque::with_capacity(capacity);
    rows.resize(rows.capacity(), seed);
    rows.rotate_left(head);
    rows.truncate(keys.len());
    for (row, &key) in rows.iter_mut().zip(keys) {
        row.0 = key;
    }
    rows
}

// Native wrapped layout first compares the key at physical slot zero. Equality
// returns that seam index. Within either sorted slice equality picks its last match.
fn expected<K: Ord>(keys: &[K], first: usize, key: &K) -> Result<usize, usize> {
    if keys.get(first) == Some(key) {
        return Ok(first);
    }
    match keys.iter().rposition(|k| k == key) {
        Some(i) => Ok(i),
        None => Err(keys.iter().take_while(|k| *k < key).count()),
    }
}

fn main() {
    assert_eq!(search::inline16(&VecDeque::from([(3, 9)]), &3), Ok(0));
    assert_eq!(search::inline32(&VecDeque::from([(3, [9; 3])]), &4), Err(1));
    let mut comparisons = 0;
    let mut split = 0;
    let mut duplicate_seams = 0;
    let corpus = [
        0,
        1,
        255,
        256,
        (1 << 63) - 1,
        1 << 63,
        u64::MAX - 1,
        u64::MAX,
    ];
    for capacity in [1, 4, 16, 64] {
        for length in 0..=capacity {
            let keys: Vec<_> = (0..length)
                .map(|i| corpus[i * corpus.len() / length])
                .collect();
            for head in 0..capacity {
                let small = ring(&keys, capacity, head, (0, u64::MAX));
                let large = ring(&keys, capacity, head, (0, [u64::MAX; 3]));
                let seam = small.as_slices().0.len();
                assert_eq!(large.as_slices().0.len(), seam);
                split += usize::from(seam < length);
                duplicate_seams +=
                    usize::from(seam > 0 && seam < length && keys[seam - 1] == keys[seam]);
                for key in corpus.into_iter().chain([2, 254, 257, (1 << 63) + 1]) {
                    let wanted = expected(&keys, seam, &key);
                    assert_eq!(search::scalar16(&small, &key), wanted);
                    assert_eq!(search::scalar32(&large, &key), wanted);
                    comparisons += 2;
                }
                for pos in 0..20 {
                    let bytes = |value: u8| {
                        let mut key = [0xa5; 20];
                        key[pos] = value;
                        key
                    };
                    let alphabet = [0, 1, 127, 128, 254, 255];
                    let addresses: Vec<_> = (0..length)
                        .map(|i| bytes(alphabet[i * 6 / length]))
                        .collect();
                    let rows = ring(&addresses, capacity, head, ([0; 20], [0xdd; 12]));
                    assert_eq!(rows.as_slices().0.len(), seam);
                    for byte in alphabet.into_iter().chain([2, 126, 129, 253]) {
                        let query = bytes(byte);
                        assert_eq!(
                            search::bytes20(&rows, &query),
                            expected(&addresses, seam, &query)
                        );
                        comparisons += 1;
                    }
                }
            }
        }
    }
    assert!(split > 0 && duplicate_seams > 0);
    println!(
        "{comparisons} comparisons, {split} split geometries, {duplicate_seams} duplicate seams"
    );
}
