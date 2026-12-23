// MIT. Node #115 CoreWriter user-state membership, 0x46dc450.
#![no_std]
include!("layout.rs");

unsafe extern "Rust" {
    fn address_hash(a: u64, b: u64, key: &User) -> u64;
    fn get_index_of(map: &Index, hash: u64, key: &User) -> Option<usize>;
}

/// # Safety
/// The map must have live, readable entries and a valid lookup table for
/// the supplied Rust helpers. Neither helper may mutate the borrowed inputs.
#[unsafe(no_mangle)]
pub unsafe fn contains_user(map: &Index, key: &User) -> bool {
    match map.len {
        0 => false,
        1 => unsafe { key == &(*map.rows).key },
        _ => unsafe {
            let hash = address_hash(map.seeds[0], map.seeds[1], key);
            get_index_of(map, hash, key).is_some()
        },
    }
}
