//! The caller whose `collect` is the matched function.
use crate::table::{Key, Keys, State};
use std::{collections::BTreeSet, net::Ipv4Addr};

/// Addresses of the keys that the state knows, in key order.
pub fn ips(keys: &BTreeSet<Key>, state: &State) -> Vec<Ipv4Addr> {
    Keys::new(keys)
        .filter_map(|k| {
            // The closure holds the state, not only its table.
            let state: &State = state;
            state.table.get(k).map(|r| r.ip)
        })
        .collect()
}
