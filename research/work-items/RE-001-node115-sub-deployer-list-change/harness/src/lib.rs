// SPDX-License-Identifier: MIT
#![allow(dead_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

mod l1_map;
use l1_map::L1Map;
use std::collections::BTreeSet;
type User = [u8; 20];
/// Five deploy actions, so that an absent key is stored as 5.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Action {
    A,
    B,
    C,
    D,
    E,
}
type Table = L1Map<Action, BTreeSet<User>>;

#[repr(C)]
pub struct Change {
    allow: bool,
    action: Action,
    user: User,
}
// Project only the metadata niche, boxed schema and two fields read by apply.
#[repr(C)]
pub struct Row {
    prefix: [u8; 0x378],
    kind: Kind,
}
pub enum Kind {
    Main,
    Hip3(Hip3),
}
#[repr(C)]
pub struct Hip3 {
    first: Vec<u8>,
    rest: [u8; 0x110],
    schema: Box<Schema>,
    suffix: [u8; 0x68],
}
#[repr(C)]
pub struct Schema {
    prefix: [u8; 0x50],
    table: Table,
    deployer: User,
}
// Unused endpoints model the width, alignment and Result niche.
#[repr(u16)]
pub enum Error {
    Layout([u128; 6]) = 0,
    NoDeployer = 0xef,
    Owned(String) = 0xf0,
    Main = 0xf3,
    /// Fixed text of the vote payload checks (tag and place observed at 0x469f2df).
    Invalid(&'static str) = 0x191,
    Last = 0x1a1,
}

/// Apply an ordered list of sub-deployer changes to a copy of the table (#115 0x469eb80).
#[inline(never)]
#[cfg_attr(not(a1), unsafe(no_mangle))]
pub fn changed(old: &Table, items: &[Change]) -> Result<Table, Error> {
    let mut seen = BTreeSet::new();
    // Cloning through an Option gives the staged copy at 0x469e352..0x469e3d8. A direct clone does not.
    let mut next = Some(old).cloned().unwrap_or_default();
    for &Change { allow, user, action } in items {
        if seen.contains(&(action, user)) {
            return Err(Error::Invalid("duplicate sub-deployer"));
        }
        // #115 builds this key a second time from the item (0x469e559). For two plain tuples
        // rustc's GVN pass reuses the first one; the tuple clone keeps them apart.
        seen.insert((action, user).clone());
        if allow {
            next.entry(action).or_default().insert(user);
        } else {
            next.entry(action).or_default().remove(&user);
        }
    }
    next.retain(|_, users| !users.is_empty());
    if !next.iter().map(|(_, users)| users.len()).all(|n| n <= 3) {
        return Err(Error::Invalid("too many sub-deployers"));
    }
    Ok(next)
}

// Retention and demotion adapted from RE-001-node115-l1map-spot-retain.
impl<K: Ord, V> L1Map<K, V> {
    // This threshold is for the measured 32-byte rows only.
    fn shrink(&mut self) {
        if let Self::Large(tree) = self
            && tree.len() < 32
        {
            *self = Self::Small(std::mem::take(tree).into_iter().collect());
        }
    }

    #[inline(never)]
    fn retain(&mut self, mut keep: impl FnMut(&K, &mut V) -> bool) {
        match self {
            Self::Small(rows) => rows.retain_mut(|(key, v)| keep(key, v)),
            Self::Large(tree) => tree.retain(keep),
        }
        self.shrink();
    }
}

// Everything below exists only for the comparison. No claim that the node exports these
// functions. They keep std operations available and set how rustc merges codegen units: the
// B-tree `map` and `navigate` units must merge while `entry`, `search`, `l1_map` and this root stay apart.
#[cfg(u1)]
#[unsafe(no_mangle)]
pub fn take_user(i: &mut std::collections::btree_set::IntoIter<User>) -> Option<User> {
    i.next()
}
#[cfg(u2)]
#[unsafe(no_mangle)]
pub fn take_row(
    i: &mut std::collections::btree_map::IntoIter<Action, BTreeSet<User>>,
) -> Option<(Action, BTreeSet<User>)> {
    i.next()
}
#[cfg(u3)]
#[unsafe(no_mangle)]
pub fn discard_rows(i: std::collections::btree_map::IntoIter<Action, BTreeSet<User>>) {
    drop(i)
}
#[cfg(u4)]
#[unsafe(no_mangle)]
pub fn reset_table(t: &mut Table) {
    *t = Table::new()
}

mod many {
    use std::collections::BTreeMap;
    type Words = BTreeMap<u32, [u64; 3]>;
    type Names = BTreeMap<u16, String>;
#[cfg(u5)]
    #[unsafe(no_mangle)]
    pub fn m0_i(m: &mut BTreeMap<u64, u64>, a: u64, b: u64) -> bool {
        m.insert(a, b).is_some()
    }
#[cfg(u6)]
    #[unsafe(no_mangle)]
    pub fn m1_t(m: &Words) -> usize {
        m.iter().fold(0, |c, (_, x)| c ^ ((x as *const _ as usize) >> 3))
    }
#[cfg(u7)]
    #[unsafe(no_mangle)]
    pub fn m1_k(m: &Words, a: &u32) -> u64 {
        m.range(a..).count() as u64
    }
#[cfg(u8)]
    #[unsafe(no_mangle)]
    pub fn m2_r(m: &mut BTreeMap<[u8; 32], u32>, a: &[u8; 32]) -> Option<u32> {
        m.remove(a)
    }
#[cfg(u9)]
    #[unsafe(no_mangle)]
    pub fn m3_r(m: &mut Names, a: &u16) -> Option<String> {
        m.remove(a)
    }
#[cfg(u10)]
    #[unsafe(no_mangle)]
    pub fn m3_t(m: &Names) -> usize {
        m.iter().fold(0, |c, (_, x)| c ^ ((x as *const _ as usize) >> 3))
    }
#[cfg(u11)]
    #[unsafe(no_mangle)]
    pub fn m3_d(m: Names) {
        drop(m)
    }
}

macro_rules! ballast {
    ($($name:ident $n:literal)*) => {$(
        #[unsafe(no_mangle)]
        pub fn $name(x: &mut [u64], y: u64) -> u64 {
            let mut s = y ^ ($n + 11);
            for v in x.iter_mut() {
                s = s.wrapping_mul(*v | ($n + 3)).rotate_left($n + 1);
                *v ^= s;
            }
            s
        }
    )*};
}
#[cfg(r0)]
ballast! { root_0 0 root_1 1 root_2 2 root_3 3 }
#[cfg(r1)]
ballast! { root_4 4 root_5 5 root_6 6 root_7 7 }
#[cfg(r2)]
ballast! { root_8 8 root_9 9 root_10 10 root_11 11 }
#[cfg(r3)]
ballast! { root_12 12 root_13 13 root_14 14 root_15 15 }
#[cfg(r4)]
ballast! { root_16 16 root_17 17 root_18 18 root_19 19 }
mod row {
    use super::*;
    #[unsafe(no_mangle)]
    pub fn apply(row: &mut Row, items: Vec<Change>) -> Result<(), Error> {
        let Kind::Hip3(hip) = &mut row.kind else {
            return Err(Error::Main);
        };
        let schema = &mut hip.schema;
        let updated = changed(&schema.table, &items)?;
        schema.table = updated;
        Ok(())
    }
}

#[cfg(a1)]
mod outcome {
    use super::*;
    /// 80 bytes; only the table at +0x18 is used here.
    #[repr(C)]
    pub struct Deployer {
        first: [u64; 3],
        table: Table,
        last: [u64; 3],
    }
    #[repr(C)]
    pub struct Outcomes {
        prefix: [u64; 0x28],
        deployers: L1Map<User, Deployer>,
    }
    impl Outcomes {
        /// Change the sub-deployers of one outcome deployer; nothing is stored when a change fails (#115 0x3c06ca0).
        #[inline(never)]
        pub fn set_sub_deployers(&mut self, user: &User, items: Vec<Change>) -> Result<(), Error> {
            let Some(old) = self.deployers.get(user).map(|d| d.table.clone()) else {
                return Err(Error::NoDeployer);
            };
            let next = changed(&old, &items)?;
            if let Some(deployer) = self.deployers.get_mut(user) {
                deployer.table = next;
            }
            Ok(())
        }
    }
    #[unsafe(no_mangle)]
    pub fn outcome_keep() {
        std::hint::black_box(Outcomes::set_sub_deployers as *const ());
    }
}
