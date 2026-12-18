// SPDX-License-Identifier: MIT
// Appended to the batch 25 map and key definitions by census.py.
fn main() {
    assert_eq!(std::mem::size_of::<(Key32, u64)>(), 40);
    let mut cases = 0;
    for byte in 0..32 {
        for n in [0usize, 1, 2, 3, 31, 63, 64, 65, 99] {
            for copies in [1, 2, 5] {
                let mut input = Vec::new();
                let mut expected = BTreeMap::new();
                for pass in 0..copies {
                    for i in (0..n).rev() {
                        let mut k = [7u8; 32];
                        k[byte] = i as u8;
                        let value = (pass as u64) << 40 | i as u64;
                        expected.insert(Key32(k), value);
                        input.push((Key32(k), value));
                    }
                }
                let map: L1Map<Key32, u64> = input.into_iter().collect();
                let rows: Vec<_> = match map {
                    L1Map::Small(d) => d.into(),
                    L1Map::Large(t) => t.into_iter().collect(),
                };
                assert!(rows.into_iter().eq(expected));
                cases += 1;
            }
        }
    }
    println!("{cases} map cases");
}
