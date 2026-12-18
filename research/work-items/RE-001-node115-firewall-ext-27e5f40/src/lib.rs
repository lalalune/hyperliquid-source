use serde::Deserialize;
use small_map::SmallMap;
use std::{hint::black_box,net::Ipv4Addr};
#[derive(Deserialize)]
pub struct FirewallEntry { pub name: String, pub allowed: bool }
#[derive(Deserialize)]
pub struct FirewallIps(SmallMap<Ipv4Addr,FirewallEntry>);
const _: () = assert!(size_of::<(Ipv4Addr, FirewallEntry)>() == 40);
#[inline(never)]
pub fn exercise(data: &[u8]) {
    if let Ok(text) = std::str::from_utf8(data) {
        drop(black_box(serde_json::from_str::<FirewallIps>(text)));
    }
    drop(black_box(rmp_serde::from_slice::<FirewallIps>(data)));
}
