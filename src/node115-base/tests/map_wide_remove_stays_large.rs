use std::mem::size_of;

use node115_base::l1_map::L1Map;

#[test]
fn remove_on_wide_row_map_keeps_large_representation() {
    assert!(size_of::<(u64, [u64; 34])>() >= 272);

    let mut map: L1Map<u64, [u64; 34]> = L1Map::new();
    map.insert(1, [1; 34]);
    map.insert(2, [2; 34]);
    assert!(map.is_large(), "wide rows promote immediately on insert");

    // Removing a missing key must not demote a wide-row tree back to Small.
    assert_eq!(map.remove(&999), None);
    assert!(
        map.is_large(),
        "wide-row map must remain Large after removing a missing key"
    );

    // Removing an existing key when len < 32 must also keep Large.
    assert_eq!(map.remove(&1), Some([1; 34]));
    assert!(
        map.is_large(),
        "wide-row map must remain Large after removing an entry"
    );
    assert_eq!(map.get(&2), Some(&[2; 34]));
}
