//! Clean-room model of the loop of node/src/consensus/server.rs that gives inactive peers an expiry time. MIT.
//! Only `Entry::or_insert_with` is matched here; names are inferred.
use bl::{Address, l1_map::L1Map};
use chrono::NaiveDateTime;
use std::{collections::btree_map::Entry, hint::black_box, net::Ipv4Addr};

/// A log line. Only the check of the cached arguments is left of it in #115.
#[inline(always)]
fn log(_line: impl FnOnce() -> String) { node115_base::build_mode::cached_arguments(); }

fn expiry(validator: &Address, ip: &Ipv4Addr, now: &NaiveDateTime) -> NaiveDateTime {
    log(|| format!("inactive {validator:?} {ip}"));
    lu::after(*now, 30.0)
}
#[inline(never)]
fn expire(until: &mut L1Map<Address, NaiveDateTime>, peers: Vec<(Address, Ipv4Addr)>, now: NaiveDateTime) {
    for (validator, ip) in peers { until.entry(validator).or_insert_with(|| expiry(&validator, &ip, &now)); }
}
/// Scaffolding: keeps the loop in the program, and gives both inserts a second caller, so that they stay calls.
pub fn keep() {
    let mut until = black_box(L1Map::default());
    expire(&mut until, black_box(Vec::new()), black_box(NaiveDateTime::MIN));
    seed(&mut until, black_box((Address([0; 20]), NaiveDateTime::MIN)));
    black_box(until);
}
#[inline(never)]
fn seed(until: &mut L1Map<Address, NaiveDateTime>, (key, value): (Address, NaiveDateTime)) {
    match until {
        L1Map::Small(rows) => rows.insert(black_box(0), (key, value)),
        L1Map::Large(tree) => if let Entry::Vacant(entry) = tree.entry(key) { black_box(entry.insert_entry(value)); },
    }
}
