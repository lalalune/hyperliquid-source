// MIT. Clean-room harness: node 115 VaultRelationship pretty JSON (issue 3925).
#![forbid(unsafe_code)]
use std::collections::BTreeSet;
use serde::{Serialize, Serializer};
pub fn to_hex_raw<'a>(v: &'a mut [u8], bytes: &[u8], skip_leading_zero: bool) -> &'a str {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    assert!(v.len() > 1 + bytes.len() * 2);
    v[0] = b'0';
    v[1] = b'x';
    let mut idx = 2;
    let first = bytes[0] >> 4;
    if first != 0 || !skip_leading_zero { v[idx] = HEX[first as usize]; idx += 1; }
    v[idx] = HEX[(bytes[0] & 0xf) as usize];
    idx += 1;
    for &b in bytes.iter().skip(1) {
        v[idx] = HEX[(b >> 4) as usize];
        v[idx + 1] = HEX[(b & 0xf) as usize];
        idx += 2;
    }
    core::str::from_utf8(&v[..idx]).unwrap()
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct H160(pub [u8; 20]);
impl Serialize for H160 {
    #[inline]
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut slice = [0u8; 42];
        serializer.serialize_str(to_hex_raw(&mut slice, &self.0, false))
    }
}
pub type User = H160;

#[derive(Serialize)]
#[serde(tag = "type", content = "data", rename_all = "camelCase")]
pub enum VaultRelationship {
    Normal,
    Child,
    Parent {
        #[serde(rename = "childAddresses")]
        child_addresses: BTreeSet<User>,
    },
}


#[derive(Serialize)] pub struct C1 { pub a: BTreeSet<User>, pub n: u64 }
#[derive(Serialize)] pub struct C2 { pub users: BTreeSet<User>, pub s: String }
#[derive(Serialize)] pub struct C3 { pub x: u32, pub authorized_users: BTreeSet<User> }
#[derive(Serialize)] pub struct C4 { pub k: String, pub v: u64, pub w: bool }

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultSummary { pub name: String, pub vault_address: User, pub leader: User, pub tvl: f64, pub is_closed: bool, pub relationship: VaultRelationship, pub create_time_millis: u64 }

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum Tg0 { Alpha0 { x: u64 }, Beta { y: String }, Gamma, Delta { z: bool, w: u32 } }
#[derive(Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum Tg1 { Alpha1 { x: u64 }, Beta { y: String }, Gamma, Delta { z: bool, w: u32 } }
#[derive(Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum Tg2 { Alpha2 { x: u64 }, Beta { y: String }, Gamma, Delta { z: bool, w: u32 } }
#[derive(Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum Tg3 { Alpha3 { x: u64 }, Beta { y: String }, Gamma, Delta { z: bool, w: u32 } }
#[derive(Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum Tg4 { Alpha4 { x: u64 }, Beta { y: String }, Gamma, Delta { z: bool, w: u32 } }
#[derive(Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum Tg5 { Alpha5 { x: u64 }, Beta { y: String }, Gamma, Delta { z: bool, w: u32 } }
#[derive(Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum Tg6 { Alpha6 { x: u64 }, Beta { y: String }, Gamma, Delta { z: bool, w: u32 } }
#[derive(Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum Tg7 { Alpha7 { x: u64 }, Beta { y: String }, Gamma, Delta { z: bool, w: u32 } }

pub fn run(n: usize) {
    println!("{}", serde_json::to_string_pretty(&[Tg0::Alpha0 { x: n as u64 }, Tg0::Beta { y: n.to_string() }, Tg0::Gamma, Tg0::Delta { z: n == 1, w: 3 }]).unwrap());
    println!("{}", serde_json::to_string_pretty(&[Tg1::Alpha1 { x: n as u64 }, Tg1::Beta { y: n.to_string() }, Tg1::Gamma, Tg1::Delta { z: n == 1, w: 3 }]).unwrap());
    println!("{}", serde_json::to_string_pretty(&[Tg2::Alpha2 { x: n as u64 }, Tg2::Beta { y: n.to_string() }, Tg2::Gamma, Tg2::Delta { z: n == 1, w: 3 }]).unwrap());
    println!("{}", serde_json::to_string_pretty(&[Tg3::Alpha3 { x: n as u64 }, Tg3::Beta { y: n.to_string() }, Tg3::Gamma, Tg3::Delta { z: n == 1, w: 3 }]).unwrap());
    println!("{}", serde_json::to_string_pretty(&[Tg4::Alpha4 { x: n as u64 }, Tg4::Beta { y: n.to_string() }, Tg4::Gamma, Tg4::Delta { z: n == 1, w: 3 }]).unwrap());
    println!("{}", serde_json::to_string_pretty(&[Tg5::Alpha5 { x: n as u64 }, Tg5::Beta { y: n.to_string() }, Tg5::Gamma, Tg5::Delta { z: n == 1, w: 3 }]).unwrap());
    println!("{}", serde_json::to_string_pretty(&[Tg6::Alpha6 { x: n as u64 }, Tg6::Beta { y: n.to_string() }, Tg6::Gamma, Tg6::Delta { z: n == 1, w: 3 }]).unwrap());
    println!("{}", serde_json::to_string_pretty(&[Tg7::Alpha7 { x: n as u64 }, Tg7::Beta { y: n.to_string() }, Tg7::Gamma, Tg7::Delta { z: n == 1, w: 3 }]).unwrap());

    let mut set = BTreeSet::new();
    set.insert(H160([n as u8; 20]));
    let v: Vec<VaultRelationship> = (0..n).map(|i| match i % 3 { 0 => VaultRelationship::Normal, 1 => VaultRelationship::Child, _ => VaultRelationship::Parent { child_addresses: set.clone() } }).collect();
    println!("{}", serde_json::to_string_pretty(&v).unwrap());
    let w: Vec<VaultSummary> = v.into_iter().map(|r| VaultSummary { name: n.to_string(), vault_address: H160([1; 20]), leader: H160([2; 20]), tvl: 1.5, is_closed: n == 4, relationship: r, create_time_millis: 5 }).collect();
    println!("{}", serde_json::to_string_pretty(&w).unwrap());
    println!("{}", serde_json::to_string_pretty(&set).unwrap());
    println!("{}", serde_json::to_string_pretty(&C1 { a: set.clone(), n: n as u64 }).unwrap());
    println!("{}", serde_json::to_string_pretty(&C2 { users: set.clone(), s: n.to_string() }).unwrap());
    println!("{}", serde_json::to_string_pretty(&C3 { x: n as u32, authorized_users: set.clone() }).unwrap());
    println!("{}", serde_json::to_string_pretty(&C4 { k: n.to_string(), v: 3, w: n == 2 }).unwrap());
}
