// Synthetic descriptor handles index offline sequences, never process memory.
use node115_execution_order::{Entry, Key, Row64, compare_64};
use node115_execution_row_selector::select_64;

fn main() {
    let low = Entry {
        key: [0; 20],
        value: 0,
    };
    let high = Entry {
        value: u64::MAX,
        ..low
    };
    let maps: [&[Entry]; 3] = [&[], &[low], &[high]];
    let mut last = [0; 20];
    last[19] = 128;
    let sets: [&[Key]; 4] = [&[], &[[0; 20]], &[[0; 20], last], &[last]];
    let mut logical = Vec::new();
    let mut images = Vec::new();
    for word in [0u64, 1 << 63, u64::MAX] {
        for (m, &map) in maps.iter().enumerate() {
            for (s, &keys) in sets.iter().enumerate() {
                logical.push(Row64 { word, map, keys });
                let mut image = [0; 64];
                image[..8].copy_from_slice(&word.to_le_bytes());
                image[8] = m as u8;
                image[40] = s as u8;
                image[56] = keys.len() as u8;
                images.push(image);
            }
        }
    }
    let mut checked = 0;
    for a in 0..images.len() {
        for b in 0..images.len() {
            for c in 0..images.len() {
                let ids = [a, b, c];
                let expected = (0..3).max_by(|&i, &j| compare_64(logical[ids[i]], logical[ids[j]]));
                let actual = select_64(
                    &ids.map(|i| images[i]),
                    |x, y| maps[x[0] as usize].cmp(maps[y[0] as usize]),
                    |d| sets[d[0] as usize],
                );
                assert_eq!(actual, expected, "{ids:?}");
                checked += 1;
            }
        }
    }
    println!(
        "logical rows={} ordered triples={} index mismatches=0",
        images.len(),
        checked
    );
}
