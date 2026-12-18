//! Build-only node #115 projection for the caller at 0x4527670.
//! The tree-search result ABI is observed; the stand-in algorithm is not target semantics.
#![allow(dead_code)]

use std::arch::asm;
use std::collections::{BTreeMap, VecDeque};
use support::Error;

#[path = "l1/src/dex_registry/clearinghouses.rs"]
mod clearinghouses;

type User = [u8; 20];
type Value = (Option<bool>, u8);

struct Found {
    node: *const u8,
    // Layout device: the target reads index at result displacement +0x18.
    padding: usize,
    index: usize,
}

type Search = Result<Found, ()>;

#[inline(never)]
fn tree_search(root: *const u8, height: usize, user: &User) -> Search {
    // Synthetic return used only to retain the observed call ABI. Never executed by main.
    Ok(Found {
        node: root,
        padding: user.as_ptr() as usize,
        index: height,
    })
}

#[inline(always)]
fn tree_get<'a>(tree: &'a BTreeMap<User, Value>, user: &User) -> Option<&'a Value> {
    // SAFETY: this is a build-only layout probe. main retains check as a function pointer
    // but never calls it; no pointer produced by the synthetic helper is dereferenced.
    unsafe {
        let root = *(tree as *const _ as *const *const u8);
        if root.is_null() {
            return None;
        }
        let height = *((tree as *const _ as *const usize).add(1));
        let found = tree_search(root, height, user).ok()?;
        Some(&*found.node.add(0xe8).cast::<Value>().add(found.index))
    }
}

#[repr(C)]
pub struct House {
    prefix: [u64; 111],
    kind: i64,
    gap: [u64; 17],
    approvals: Option<Rows>,
    rest: [u64; 29],
}

pub enum Rows {
    Ring(VecDeque<(User, Value)>),
    Tree(BTreeMap<User, Value>),
}

impl Rows {
    #[inline(never)]
    fn find(rows: &VecDeque<(User, Value)>, user: &User) -> Result<usize, usize> {
        rows.binary_search_by(|(key, _)| key.cmp(user))
    }

    fn get(&self, user: &User) -> Option<&Value> {
        match self {
            Self::Tree(tree) => tree_get(tree, user),
            Self::Ring(rows) => rows.get(Self::find(rows, user).ok()?).map(|(_, v)| v),
        }
    }
}

#[inline(never)]
pub fn check(
    user: &User,
    index: usize,
    houses: &Vec<House>,
    reducing: bool,
) -> Result<bool, Error> {
    let mut reducing = reducing as u32;
    unsafe { std::ptr::write_volatile(&mut reducing, reducing); }
    let hold0: u64;
    unsafe { asm!("/* {0} */", out(reg) hold0, options(nomem, nostack, preserves_flags)); }
    let hold1: u64;
    unsafe { asm!("/* {0} */", out(reg) hold1, options(nomem, nostack, preserves_flags)); }
    let house = clearinghouses::get(houses, index);
    unsafe { asm!("/* {0} */", in(reg) hold0, options(nomem, nostack, preserves_flags)); }
    unsafe { asm!("/* {0} */", in(reg) hold1, options(nomem, nostack, preserves_flags)); }
    if house.kind == i64::MIN {
        return Ok(true);
    }
    let Some(rows) = &house.approvals else {
        return Ok(true);
    };
    let restricted = rows.get(user).and_then(|v| v.0).ok_or_else(|| Error::Required)?;
    if reducing as u8 == 0 && restricted {
        return Err(Error::Rejected);
    }
    let tag = &house.approvals as *const _ as *const i64;
    // Build-only device for the observed final tag reread; check is never called by main.
    Ok(unsafe { *tag } == i64::MIN + 1)
}

fn main() {
    std::hint::black_box(check as fn(&User, usize, &Vec<House>, bool) -> Result<bool, Error>);
}
