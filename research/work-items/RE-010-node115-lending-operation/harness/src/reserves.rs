//! The map of lending reserves by token (value 176 bytes), in a codegen unit of its own.
use base_l1::l1_map::L1Map;
pub struct Reserve(pub [u64; 22]);
#[repr(transparent)]
pub struct Reserves(pub L1Map<u64, Reserve>);
impl Reserves { pub fn contains(&self, token: u64) -> bool { self.0.contains_key(&token) } }
pub fn weight() { let x = 1u8; fill1000!(x); fill1000!(x); }
