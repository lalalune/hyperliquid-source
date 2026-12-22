// MIT. Structural witness for the captured collection.
use std::collections::BTreeSet;
type Keys = BTreeSet<[u8; 20]>;

#[no_mangle]
pub fn capture(keys: &Keys) -> Keys {
    keys.clone()
}

#[no_mangle]
pub fn member(keys: &Keys, query: &[u8; 20]) -> bool {
    keys.contains(query)
}

fn key(n: u16) -> [u8; 20] {
    let mut k = [0; 20];
    k[18..].copy_from_slice(&n.to_be_bytes());
    k
}

fn main() {
    for count in [0, 1, 11, 12, 23, 215] {
        let mut original: Keys = (1..=count).map(|n| key(n * 2)).collect();
        let snapshot = capture(&original);
        original.clear();
        for q in (0..=count * 2 + 1).chain([65535]) {
            println!("{count} {q} {}", member(&snapshot, &key(q)) as u8);
        }
    }
}
