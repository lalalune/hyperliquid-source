//! Keys of names, at 0x1546aa0 and 0x15472b0. The panic Locations of the node
//! fix three source positions: 29:39, 52:9 and 52:28.
use parking_lot::RwLock;
use std::collections::HashMap;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::LazyLock;

/// Keys of the long names seen so far.
static LONG: LazyLock<RwLock<HashMap<String, u128>>> = LazyLock::new(|| RwLock::new(HashMap::new()));

#[inline(always)]
fn hash_of(value: &impl Hash) -> u64 {
    let mut hasher = DefaultHasher::new();
    value.hash(&mut hasher);
    hasher.finish()
}

fn pack_name(name: &str) -> Option<u128> {
    let bytes = name.as_bytes();
    if bytes.len() > 16 { None } else { Some(pack_rec(bytes, 0)) }
}

/// A name of at most 16 bytes is its own key. A longer one gets ten letters
/// from its hash, and the key of those.
pub fn short_string(name: &str) -> u128 {
    pack_name(name).unwrap_or_else(|| {
        if let Some(key) = LONG.read().get(name) { return *key; }
        let letters: String = (0..10).map(|i| (b'A' + (hash_of(&(name, i)) % 26) as u8) as char).collect();
        let key = pack_name(&letters).unwrap();
        let full = LONG.read().len() >= 100_000;
        if !full {
            LONG.write().insert(name.to_string(), key);
        }
        key
    })
}

/// How many long names are kept.
pub fn known() -> usize {
    LONG.read().len()
}

/// The bytes from `i` on as a little-endian number.
///
/// # Panics
/// On an index past the end, and when a byte after the sixteenth is not zero.
#[inline(never)]
pub fn pack_rec(bytes: &[u8], i: usize) -> u128 {
    if i == bytes.len() {
        0
    } else {
        bytes[i] as u128 + pack_rec(bytes, i + 1) * 256
    }
}
