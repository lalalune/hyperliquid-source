//! Stand-in for the definition the node 115 dex_registry code imports from another crate (MIT).
//! Only the signature matters: the target reaches it through the GOT (0x446a8e0).
pub struct Ch { _p: [u8; 0x510] }
pub struct Engine { pub x: Vec<u64> }
#[inline(never)]
pub fn label_taken(label: &str, chs: &Vec<Ch>, eng: &Engine) -> bool {
    std::hint::black_box((label, chs as *const Vec<Ch>, eng as *const Engine)).0.is_empty()
}
