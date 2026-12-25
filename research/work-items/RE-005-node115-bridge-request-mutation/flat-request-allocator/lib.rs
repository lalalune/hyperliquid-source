include!("../flat-request-growth/growth.rs");

// Exercise the generic alignment branch even under whole-program optimization.
#[repr(align(32))]
pub struct Block(pub [u8; 32]);

pub fn reserve_blocks(v: &mut Vec<Block>, additional: usize) {
    v.reserve(additional);
}
