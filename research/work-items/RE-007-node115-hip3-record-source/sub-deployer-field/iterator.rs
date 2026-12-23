use std::collections::{BTreeSet, btree_map::Iter};
type Addrs = BTreeSet<[u8; 20]>;
#[used]
static NEXT: fn(&mut Iter<'static, u8, Addrs>) -> Option<(&'static u8, &'static Addrs)> =
    Iterator::next;
