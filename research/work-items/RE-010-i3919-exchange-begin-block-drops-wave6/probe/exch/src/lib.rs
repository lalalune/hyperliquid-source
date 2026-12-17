//! RE-010 probe (MIT) for two exchange begin-block drop functions in node #115 0x2bdf8f0:
//! drop_in_place of an L1Map into-iterator (0x2c87980) and the btree_map::IntoIter drop it calls
//! (0x247f880). L1Map is the foundation lane's src/node115-base/src/l1_map.rs, included verbatim.
//! The key, V128 field types and the nested map's value type are stand-ins of the same size.
extern crate base;
#[path = "../../../../../../src/node115-base/src/l1_map.rs"]
#[allow(dead_code)]
pub mod l1_map;
use l1_map::L1Map;
pub struct V128 { pub a: String, pub b: String, pub m: L1Map<u64, [u64; 4]>, pub rest: [u64; 6] }
pub enum MapIter {
    Large(std::collections::btree_map::IntoIter<[u8; 32], V128>),
    Small(std::collections::vec_deque::IntoIter<([u8; 32], V128)>),
}
#[unsafe(no_mangle)]
pub fn zz_drop_mi(x: Box<MapIter>) -> Box<dyn std::any::Any> { x }
