// MIT. Stand-in callee crate for RE-001-node115-l1map-values-collect-v184. Only the layouts and the
// signature of g matter to the compared collect: g is called through the GOT because it lives in
// another crate. Node 0x44ab020 (unregistered) looks up an L1Map<[u8; 20], _> held at value +0x50.
#[derive(Clone, Copy)]
pub struct A20(pub [u8; 20]);
#[derive(Clone, Copy)]
pub struct B24(pub [u64; 3]);
/// 20-byte key: node next 0x513a740 keeps parent_idx at 0x8cc (8 + 11 * 20 + 11 * 184).
pub struct Address(pub [u8; 20]);
/// 184-byte, 8-aligned value (row stride 0xd0, value at +0x18).
pub struct V184(pub [u64; 23]);

#[inline(never)]
pub fn g(v: &V184, a: A20, b: B24) -> u64 {
    std::hint::black_box((v as *const V184, a.0, b.0));
    0
}
