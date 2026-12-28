// Driver for the second 40-byte row split. This source replaces only
// the standalone entry point of the existing specialized map probe.
#[inline(never)]
pub fn prune(map: &mut L1Map<u64, [u8; 32]>, key: &u64) {
    *map = map.split_off(key);
}

fn main() {
    std::hint::black_box(prune as fn(_, _));
    std::hint::black_box(L1Map::<u64, [u8; 32]>::split_off as fn(_, _) -> _);
}
