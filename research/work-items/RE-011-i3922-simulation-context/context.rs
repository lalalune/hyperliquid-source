// MIT. Compile-only layout hypothesis for a simulation context.
// Payloads and the hasher are opaque. Field order constrains destruction.
use std::collections::HashMap;
struct Seed(u64);
type Small = HashMap<[u64; 4], [u64; 4], Seed>;
struct Overlay {
    info: Info,
    slots: Small,
    flags: u64,
    #[cfg(wide)]
    extra: u64,
}
struct Cache {
    state: HashMap<[u8; 20], Overlay, Seed>,
    code: HashMap<[u8; 32], Arc<Code>, Seed>,
    logs: Vec<Log>,
    hashes: Small,
}
#[inline(never)]
pub fn keep() {
    black_box(std::ptr::drop_in_place::<Cache> as unsafe fn(_));
    black_box(std::ptr::drop_in_place::<Log> as unsafe fn(_));
}
