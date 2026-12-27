mod jem;
#[allow(dead_code)] mod l1_map;
use l1_map::L1Map;
use std::collections::BTreeMap;
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(pub [u8; 20]);
pub type InnerTree = BTreeMap<Address, ()>;
pub type Value = (InnerTree, u64);
#[inline(never)]
pub fn address_map_remove(m: &mut L1Map<Address, Value>, k: &Address) -> bool { m.remove(k).is_none() }
#[inline(never)]
pub fn outer_rows(t: BTreeMap<Address, Value>) -> Vec<(Address, Value)> { t.into_iter().collect() }
#[inline(never)]
pub fn inner_rows(t: InnerTree) -> Vec<(Address, ())> { t.into_iter().collect() }
#[unsafe(no_mangle)]
pub fn keep() -> [*const (); 3] { [address_map_remove as *const (), outer_rows as *const (), inner_rows as *const ()] }
