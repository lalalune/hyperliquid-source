#![forbid(unsafe_code)]
use std::collections::{BTreeMap, VecDeque};
@EXT@
use ext::{User, Account};
pub enum Map {
    Small(VecDeque<(User, Account)>),
    Large(BTreeMap<User, Account>),
}
#[repr(C)]
pub struct Exchange {
    pub prefix: [u8; 0x90],
    pub spot: [u8; 48],
    pub other: [u8; 0xa18 - 0x90 - 48],
    pub map: Map,
}
impl Map {
    fn get(&self, key: User) -> Option<&Account> {
        match self {
            Map::Small(ring) => ext::locate(ring, &key)
                .ok()
                .and_then(|i| ring.get(i))
                .map(|(_, v)| v),
            Map::Large(tree) => tree.get(&key),
        }
    }
}
@RESOLVE@
