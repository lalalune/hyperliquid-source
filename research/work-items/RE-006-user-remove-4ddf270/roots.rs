// MIT. Layout probe for user cancellation. Nested types model ownership only.
pub mod mymap;
use mymap::L1Map;
use std::collections::{BTreeMap, VecDeque};

pub type User = [u8; 20];

#[derive(Default)]
pub struct Account {
    pub tree: BTreeMap<u64, ()>,
    pub ids: VecDeque<u64>,
    pub nested: L1Map<u64, Vec<u64>>,
}
const _: () = {
    assert!(size_of::<Option<Account>>() == 88);
    assert!(std::mem::offset_of!(Account, ids) == 0);
    assert!(std::mem::offset_of!(Account, nested) == 32);
    assert!(std::mem::offset_of!(Account, tree) == 64);
    assert!(size_of::<(User, Account)>() == 112);
};

pub fn remove(m: &mut L1Map<User, Account>, who: &User) -> Option<Account> {
    m.remove(who)
}

pub fn dispose(a: Account) {
    drop(a);
}

pub fn clean(map: &mut L1Map<User, Account>, listed: &std::collections::BTreeSet<User>) {
    map.retain(|key, _| !listed.contains(key));
}
