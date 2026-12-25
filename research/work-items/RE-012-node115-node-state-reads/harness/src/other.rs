//! More users of the map, so that its searches stay functions of their own. They must not share a codegen unit with the
//! closures: their shorter call chain would bring `search_tree` into them.
use crate::{lookup::check, model::L1Map};
use sampler::Address;
use std::{collections::BTreeMap, hint::black_box, net::Ipv4Addr};

#[inline(never)]
pub fn others(map: &mut BTreeMap<Address, Ipv4Addr>, key: &Address) {
    black_box(map.get(key));
    black_box(map.contains_key(key));
    black_box(map.remove(key));
    black_box(map.get_mut(key));
    black_box(map.range(*key..).next());
}
#[inline(never)]
pub fn find(map: &L1Map<Address, Ipv4Addr>) -> bool {
    fill!(check(map.get(&[2; 20]).unwrap()));
    map.get(&[1; 20]).is_some()
}
