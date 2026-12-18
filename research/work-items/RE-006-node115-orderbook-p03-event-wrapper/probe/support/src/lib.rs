//! Stand-in for the level lookup the node 115 code imports from another crate (MIT).
//! Only the signature matters: the target calls it through the GOT (0x3c11570, l1/src/books.rs).
pub struct Lv(pub [u64; 4]);
pub struct Px(pub [u64; 4]);
#[inline(never)]
pub fn ctx_lv<'a>(lv: &'a Lv, asset: u64, px: &Px) -> &'a Lv {
    std::hint::black_box((lv, asset, px as *const Px)).0
}
