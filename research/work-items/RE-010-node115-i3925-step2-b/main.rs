// MIT. Typed operations from RE-010-i3925-vaults-create-row.
#![forbid(unsafe_code)]
use indexmap::{map::Entry, IndexMap};
use std::hint::black_box;
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct User([u8; 20]);
impl std::hash::Hash for User {
    #[inline(always)]
    fn hash<H: std::hash::Hasher>(&self, h: &mut H) {
        h.write(&self.0);
    }
}
#[derive(Clone)]
pub struct SubAccount {
    pub name: Label,
    pub sub_account_user: User,
    pub master: User,
}
pub struct Label(String);
impl Clone for Label {
    #[inline(never)]
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}
type SubAccountsByMaster = IndexMap<User, Vec<SubAccount>>;
#[inline(never)]
fn key<'a>(t: &'a mut SubAccountsByMaster, k: &User) -> Entry<'a, User, Vec<SubAccount>> {
    t.entry(*k)
}
#[inline(never)]
fn rows(e: Entry<'_, User, Vec<SubAccount>>) -> &mut Vec<SubAccount> {
    e.or_default()
}
#[inline(never)]
fn append(t: &mut SubAccountsByMaster, row: SubAccount) -> SubAccount {
    rows(key(t, &row.master)).push(row.clone());
    row
}
mod cases;
fn main() {
    drive();
    cases::run();
    black_box(append as fn(&mut SubAccountsByMaster, SubAccount) -> SubAccount);
    #[cfg(expose)]
    black_box(
        key as for<'a> fn(&'a mut SubAccountsByMaster, &User) -> Entry<'a, User, Vec<SubAccount>>,
    );
}
pub fn drive() {
    core::hint::black_box(
        indexmap::IndexMap::<User, User>::insert
            as fn(&mut indexmap::IndexMap<User, User>, User, User) -> Option<User>,
    );
    core::hint::black_box(
        SubAccountsByMaster::entry
            as fn(&mut SubAccountsByMaster, User) -> indexmap::map::Entry<User, Vec<SubAccount>>,
    );
    core::hint::black_box(
        indexmap::map::Entry::<User, Vec<SubAccount>>::or_default
            as fn(
                indexmap::map::Entry<'static, User, Vec<SubAccount>>,
            ) -> &'static mut Vec<SubAccount>,
    );
    core::hint::black_box(other_key as fn(&mut indexmap::IndexMap<Key, u64>, &Key));

    core::hint::black_box(lookups as fn(&mut SubAccountsByMaster, &User));
    core::hint::black_box(SubAccountsByMaster::get::<User>);
    core::hint::black_box(SubAccountsByMaster::get_mut::<User>);
    core::hint::black_box(SubAccountsByMaster::get_full::<User>);
    core::hint::black_box(SubAccountsByMaster::get_index_of::<User>);
}

fn lookups(m: &mut SubAccountsByMaster, k: &User) {
    use std::hint::black_box;
    black_box(m.get(black_box(k)));
    black_box(m.get_mut(black_box(k)));
    black_box(m.get_index_of(black_box(k)));
    black_box(m.get_full(k));
    black_box(m.insert(*k, Vec::new()));
    black_box(m.entry(*k).or_default());
    black_box(m.contains_key(k));
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Key([u8; 16]);
impl std::hash::Hash for Key {
    #[cfg_attr(companion, inline(always))]
    fn hash<H: std::hash::Hasher>(&self, h: &mut H) {
        h.write(&self.0);
    }
}

fn other_key(m: &mut indexmap::IndexMap<Key, u64>, k: &Key) {
    use std::hint::black_box;
    black_box(m.get(k));
    black_box(m.get_mut(k));
    black_box(m.insert(*k, 1));
    black_box(m.contains_key(k));
}
