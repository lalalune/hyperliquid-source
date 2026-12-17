//! RE-010 #3924. Native layout projection for both representations at +0xa18.
//! The caller handles the indexed fallback when the first lookup misses.
use std::collections::{BTreeMap, VecDeque};
type User = [u8; 20];
#[repr(C, align(8))]
pub struct Account {
    /// Interior mutability of the unobserved prefix is a codegen hypothesis.
    pub before: std::cell::Cell<[u8; 0xa0]>,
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
    fn get(&self, key: &User) -> Option<&Account> {
        match self {
            Map::Small(ring) => ring
                .binary_search_by(|(k, _)| k.cmp(key))
                .ok()
                .and_then(|i| ring.get(i))
                .map(|(_, v)| v),
            Map::Large(tree) => tree.get(key),
        }
    }
}
mod resolver {
    use super::*;
    #[inline(never)]
    pub fn resolve(ctx: &Exchange, user: &User) -> Option<User> {
        let row = ctx.map.get(&{ *user })?;
        let next = row.target;
        Some(ctx.map.get(&next).map_or(row.target, |x| x.target))
    }
}
pub use resolver::resolve;
#[cfg(not(test))]
fn main() {
    std::hint::black_box(resolve as *const ());
}
const _: () = {
    assert!(std::mem::offset_of!(Exchange, map) == 0xa18);
    assert!(std::mem::offset_of!(Account, target) == 0xa0);
    assert!(std::mem::size_of::<Account>() == 0xb8);
    assert!(std::mem::size_of::<(User, Account)>() == 0xd0);
};
