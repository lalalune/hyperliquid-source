use dex_registry::registry::{
    asset::{AssetFailure, AssetMetadata, AssetRecord},
    tables::{IndexedMetadata, MarginTables},
    Pdi,
};
use std::collections::VecDeque;

#[test]
fn unsigned_table_membership_and_error_order() {
    for n in [0, 1, 11, 12, 144, 512] {
        let mut ring = VecDeque::with_capacity(513);
        for _ in 0..510 {
            ring.push_back((0, [0u64; 8]));
        }
        ring.drain(..509);
        let keys: Vec<_> = (0..n)
            .map(|i| if i + 1 == n { u32::MAX } else { 50 + 2 * i })
            .collect();
        ring.extend(keys.iter().map(|&k| (k, [1; 8])));
        ring.pop_front();
        if n > 3 {
            assert!(!ring.as_slices().1.is_empty());
        }
        let tree = ring.iter().copied().collect();
        for tables in [MarginTables::Flat(ring), MarginTables::Tree(tree)] {
            let mut meta = IndexedMetadata {
                assets: AssetMetadata {
                    pdi: Pdi(2),
                    records: vec![],
                },
                tables,
            };
            for key in (48..1080).chain([1 << 31, u32::MAX - 1, u32::MAX]) {
                assert_eq!(meta.tables.contains(key), keys.contains(&key));
                let record = AssetRecord {
                    name: b"X".to_vec(),
                    key,
                    flag: 1,
                    decimals: 6,
                };
                let bad = "x".repeat(101);
                let result = meta.register_text(record.clone(), &bad, |_| panic!(), |_| panic!());
                let error = if key < 50 || keys.contains(&key) {
                    AssetFailure::ValueLength
                } else {
                    AssetFailure::UnknownKey(key)
                };
                assert_eq!(result, Err(error));
                assert!(meta.assets.records.is_empty());
            }
        }
    }
}
