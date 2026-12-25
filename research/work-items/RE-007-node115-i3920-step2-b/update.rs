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

#[unsafe(no_mangle)]
pub fn apply(row: &mut Row, items: Vec<Change>) -> Result<(), Error> {
    let Kind::Hip3(hip) = &mut row.kind else {
        return Err(Error::Main);
    };
    let schema = &mut hip.schema;
    let owner = Some(schema.deployer);
    // Holding the result before assignment separates the new table and error temporaries.
    let updated = changed(&schema.table, &items, owner)?;
    schema.table = updated;
    Ok(())
}

#[inline(never)]
pub fn changed(old: &Table, items: &[Change], deployer: Option<User>) -> Result<Table, Error> {
    let mut seen = BTreeSet::new();
    let mut next = old.clone();
    for &Change {
        action,
        user,
        allow,
    } in items
    {
        if Some(user) == deployer {
            return Err(Error::Invalid("cannot set deployer as sub-deployer".into()));
        }
        if seen.contains(&(action, user)) {
            return Err(Error::Invalid("duplicate sub-deployer".into()));
        }
        seen.insert((action, user));
        if allow {
            next.entry(action).or_default().insert(user);
        } else {
            next.entry(action).or_default().remove(&user);
        }
    }
    next.retain(|_, users| !users.is_empty());
    for (_, users) in next.iter() {
        if users.len() > 3 {
            return Err(Error::Invalid("too many sub-deployers".into()));
        }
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
// Other consumers keep owning iterator operations available to the optimizer.
// No claim that the node exports these functions.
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
// An independent table replacement in this unit makes apply a non-terminal frame.
#[unsafe(no_mangle)]
pub fn reset_table(t: &mut Table) {
    *t = Table::new()
}
