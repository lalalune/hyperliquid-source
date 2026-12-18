// SPDX-License-Identifier: MIT
//! Project extraAgents from the observed reader offset.
use chrono::{DateTime, Utc};
#[derive(PartialEq, Eq, Copy, Clone)]
#[repr(transparent)]
pub struct Address([u8; 20]);
impl std::hash::Hash for Address {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        state.write(&self.0)
    }
}
#[repr(C)]
pub struct Agent {
    name: String,
    expiry: Option<DateTime<Utc>>,
    address: Address,
}
#[repr(C)]
pub struct Row {
    expiry: Option<u64>,
    name: String,
    address: Address,
}
#[repr(C)]
pub struct Reader {
    prefix: [u8; 0x46a8],
    map: indexmap::IndexMap<Address, Vec<Agent>>,
}
#[no_mangle]
pub fn extra(r: &Reader, k: &Address) -> Vec<Row> {
    let Some(entries) = r.map.get(k) else {
        return vec![];
    };
    entries.iter().map(Row::from).collect()
}

#[cfg(not(direct))]
pub fn to_ms(x: DateTime<Utc>) -> u64 {
    x.timestamp_millis().max(0) as u64
}

impl From<&Agent> for Row {
    fn from(e: &Agent) -> Self {
        Row {
            name: e.name.clone(),
            address: e.address,
            #[cfg(not(direct))]
            expiry: e.expiry.map(to_ms),
            #[cfg(direct)]
            expiry: e.expiry.map(|x| x.timestamp_millis().max(0) as u64),
        }
    }
}
const _: () = {
    use std::mem::offset_of;
    assert!(size_of::<Agent>() == 56 && size_of::<Row>() == 64);
    assert!(offset_of!(Agent, expiry) == 24 && offset_of!(Agent, address) == 36);
    assert!(offset_of!(Row, name) == 16 && offset_of!(Row, address) == 40);
    assert!(offset_of!(Reader, map) == 0x46a8);
};
