// SPDX-License-Identifier: MIT
#![allow(dead_code)]
#[cfg(test)]
mod cases;
#[cfg(not(test))]
mod jem;
mod keys;
mod l1_map;
use keys::Hip3DeployActionVariant as Action;
use l1_map::L1Map;
use std::collections::BTreeSet;
type User = [u8; 20];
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
    Invalid(String) = 0xf0,
    Main = 0xf3,
    Last = 0x1a1,
}

/// Apply an ordered list of sub-deployer changes to a copy of the table (#115 0x469e2e0).
#[inline(never)]
#[unsafe(no_mangle)]
pub fn changed(old: &Table, items: &[Change], deployer: Option<User>) -> Result<Table, Error> {
    let mut seen = BTreeSet::new();
    // Cloning through an Option gives the staged copy at 0x469e352..0x469e3d8. A direct clone does not.
    let mut next = Some(old).cloned().unwrap_or_default();
    for &Change { allow, user, action } in items {
        if deployer == Some(user) {
            return Err(Error::Invalid("cannot set deployer as sub-deployer".into()));
        }
        if seen.contains(&(action, user)) {
            return Err(Error::Invalid("duplicate sub-deployer".into()));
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
        return Err(Error::Invalid("too many sub-deployers".into()));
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
#[unsafe(no_mangle)]
pub fn take_user(i: &mut std::collections::btree_set::IntoIter<User>) -> Option<User> {
    i.next()
}
#[unsafe(no_mangle)]
pub fn take_row(
    i: &mut std::collections::btree_map::IntoIter<Action, BTreeSet<User>>,
) -> Option<(Action, BTreeSet<User>)> {
    i.next()
}
#[unsafe(no_mangle)]
pub fn discard_rows(i: std::collections::btree_map::IntoIter<Action, BTreeSet<User>>) {
    drop(i)
}
#[unsafe(no_mangle)]
pub fn reset_table(t: &mut Table) {
    *t = Table::new()
}

mod many {
    use std::collections::BTreeMap;
    type Words = BTreeMap<u32, [u64; 3]>;
    type Names = BTreeMap<u16, String>;
    #[unsafe(no_mangle)]
    pub fn m0_i(m: &mut BTreeMap<u64, u64>, a: u64, b: u64) -> bool {
        m.insert(a, b).is_some()
    }
    #[unsafe(no_mangle)]
    pub fn m1_t(m: &Words) -> usize {
        m.iter().fold(0, |c, (_, x)| c ^ ((x as *const _ as usize) >> 3))
    }
    #[unsafe(no_mangle)]
    pub fn m1_k(m: &Words, a: &u32) -> u64 {
        m.range(a..).count() as u64
    }
    #[unsafe(no_mangle)]
    pub fn m2_r(m: &mut BTreeMap<[u8; 32], u32>, a: &[u8; 32]) -> Option<u32> {
        m.remove(a)
    }
    #[unsafe(no_mangle)]
    pub fn m3_r(m: &mut Names, a: &u16) -> Option<String> {
        m.remove(a)
    }
    #[unsafe(no_mangle)]
    pub fn m3_t(m: &Names) -> usize {
        m.iter().fold(0, |c, (_, x)| c ^ ((x as *const _ as usize) >> 3))
    }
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
ballast! { root_0 0 root_1 1 root_2 2 root_3 3 root_4 4 root_5 5 root_6 6 root_7 7 root_8 8 root_9 9
    root_10 10 root_11 11 root_12 12 root_13 13 root_14 14 root_15 15 root_16 16 root_17 17 root_18 18 root_19 19 }

#[cfg(test)]
use row::apply;
mod row {
    use super::*;
    #[unsafe(no_mangle)]
    pub fn apply(row: &mut Row, items: Vec<Change>) -> Result<(), Error> {
        let Kind::Hip3(hip) = &mut row.kind else {
            return Err(Error::Main);
        };
        let schema = &mut hip.schema;
        let owner = Some(schema.deployer);
        let updated = changed(&schema.table, &items, owner)?;
        schema.table = updated;
        Ok(())
    }
}
