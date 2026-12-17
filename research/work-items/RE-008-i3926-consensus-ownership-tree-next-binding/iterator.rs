//! Independently authored instantiation of the public Rust BTreeMap iterator.
//! The 72-byte value is opaque: no signature operations are performed.
use std::collections::btree_map::Iter;
#[repr(C)]
pub struct OpaqueValue(pub [u64; 9]);
#[no_mangle]
#[inline(never)]
pub fn qc_tree_next<'a>(it: &mut Iter<'a, [u8; 20], OpaqueValue>)
    -> Option<(&'a [u8; 20], &'a OpaqueValue)>
{
    it.next()
}
