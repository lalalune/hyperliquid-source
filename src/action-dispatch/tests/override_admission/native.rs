#![forbid(unsafe_code)]
use std::collections::{BTreeMap, VecDeque};
type User = [u8; 20];
#[repr(C, align(8))]
pub struct Account {
    pub before: [u8; 0xa0],
    pub target: User,
}
pub enum Map {
    Small(VecDeque<(User, Account)>),
    Large(BTreeMap<User, Account>),
}
#[repr(C)]
pub struct Exchange {
    pub prefix: [u8; 0xa18],
    pub map: Map,
}
impl Map {
    #[inline(never)]
    fn locate(ring: &VecDeque<(User, Account)>, key: &User) -> Result<usize, usize> {
        ring.binary_search_by(|(k, _)| k.cmp(key))
    }
    #[inline(always)]
    fn get(&self, key: User) -> Option<&Account> {
        match self {
            Map::Small(ring) => Self::locate(ring, &key)
                .ok()
                .and_then(|i| ring.get(i))
                .map(|(_, v)| v),
            Map::Large(tree) => tree.get(&key),
        }
    }
}
pub fn resolve(ctx: &Exchange, user: &std::cell::Cell<User>) -> Option<User> {
    ctx.map
        .get(user.get())
        .map(|a| ctx.map.get(a.target).map_or(a.target, |b| b.target))
}
