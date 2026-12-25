//! Two fixed-path loaders of FileModTimeTracker (node 0x2c7ee90 and 0x2c7f100). Value types are layout stand-ins.
use crate::{file_mod_time_tracker::Tracked, FileModTimeTracker};
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;

/// node_config.json (reader 0x26a3270, 56-byte value; the unwind pad of 0x2c7ee90 frees one Vec of 4-byte rows at +0).
#[derive(Deserialize, Serialize)]
pub struct NodeConfig { pub ips: Vec<Ipv4Addr>, pub a: u64, pub b: u64, pub c: u64, pub d: u64 }

/// 32 bytes, error marker 0x8000000000000001 (a ring or a tree); read as the newtype FirewallIps (reader 0x26a3cb0).
#[derive(Deserialize, Serialize)]
pub enum IpStore { Small(std::collections::VecDeque<IpRow>), Large(std::collections::BTreeMap<u64, IpNote>) }
/// 40-byte ring row with its only heap field at +8 (the drop 0x2ca96e0 frees a String at +8 of each 0x28-byte row).
#[derive(Deserialize, Serialize)]
#[repr(C)]
pub struct IpRow { pub a: u64, pub s: String, pub b: u64 }
/// 32-byte tree value with a String at +0 (0x2ca96e0 frees one String per 32-byte slot).
#[derive(Deserialize, Serialize)]
#[repr(C)]
pub struct IpNote { pub s: String, pub a: u64 }
#[derive(Deserialize, Serialize)]
pub struct FirewallIps(pub IpStore);
impl Default for FirewallIps { fn default() -> Self { FirewallIps(IpStore::Small(Default::default())) } }
impl Tracked for FirewallIps { const NAME: &'static str = "firewall_ips"; }
