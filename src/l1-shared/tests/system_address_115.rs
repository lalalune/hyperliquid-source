//! Replays the 570 vectors that `research/work-items/RE-010-i3914-system-address-predicate/verify.py`
//! executed on node #115 `0x421a680` (static interpretation of the target bytes; the node never ran).

use l1_shared::system_address::is_system_address;

#[test]
fn target_vectors() {
    let text = include_str!("system_address_vectors.tsv");
    let mut count = 0;
    let mut accepted = 0;
    for line in text.lines() {
        let (hex, expected) = line.split_once('\t').expect("two columns");
        assert_eq!(hex.len(), 40);
        let mut address = [0u8; 20];
        for (i, byte) in address.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
        }
        let expected = match expected {
            "1" => true,
            "0" => false,
            other => panic!("bad result {other}"),
        };
        assert_eq!(is_system_address(&address), expected, "{hex}");
        count += 1;
        accepted += expected as usize;
    }
    assert_eq!((count, accepted), (570, 107));
}
