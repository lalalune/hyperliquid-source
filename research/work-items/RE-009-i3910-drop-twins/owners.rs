use hl_resid_btmap::db::{Db, E3};
use std::{collections::BTreeMap, sync::Arc};
pub struct Hub {
    pub dbs: BTreeMap<E3, Arc<Db>>,
}
#[inline(never)]
pub fn release(h: Arc<Hub>) {
    drop(h);
}

// A second layout exercises a larger key and the Arc path for a payload
// with no fields that need Drop. The binary constrains sizes only.
pub type Wide = BTreeMap<std::net::IpAddr, Arc<[u64; 5]>>;
#[inline(never)]
pub fn release_value(h: Arc<[u64; 5]>) {
    drop(h);
}
