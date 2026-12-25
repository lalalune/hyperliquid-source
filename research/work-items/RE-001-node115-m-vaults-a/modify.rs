// SPDX-License-Identifier: MIT
#![allow(dead_code)]
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use l1_map::{Iter, L1Map};
type Address = [u8; 20];
type Perps = L1Map<u32, [i64; 3]>;
type Spots = L1Map<u32, [u64; 4]>;

#[repr(C)]
struct Relation {
    kind: u64,
    storage: [std::mem::MaybeUninit<u64>; 3],
}
impl Drop for Relation {
    fn drop(&mut self) {
        if self.kind >= 2 {
            unsafe { hooks::release(&mut self.storage) }
        }
    }
}
impl Relation {
    fn empty(kind: u64) -> Self {
        use std::mem::MaybeUninit as Word;
        Self {
            kind,
            storage: [Word::new(0), Word::uninit(), Word::new(0)],
        }
    }
}
#[repr(C)]
pub struct Vault {
    relation: Relation,
    name: String,
    description: String,
    gap: [u8; 32],
    commission: f64,
    lockup: f64,
    reserved: [u8; 12],
    address: Address,
    tail: [u8; 21],
    b5: bool,
    b6: bool,
    b7: bool,
}
#[repr(C)]
pub struct Action {
    commission: Option<u64>,
    lockup: Option<u64>,
    name: Option<String>,
    description: Option<String>,
    address: Address,
    convert: bool,
    b5: Option<bool>,
    b6: Option<bool>,
    b7: Option<bool>,
}
#[repr(C)]
pub struct Context<'a> {
    house: &'a House,
    perps: &'a Perps,
    spots: &'a Spots,
}
#[repr(C)]
struct House {
    prefix: [u8; 96],
    users: [u8; 232],
    marks: u64,
}
#[repr(C)]
struct Summary {
    prefix: [u64; 2],
    exposure: u64,
    rest: [u64; 7],
}
#[repr(u16)]
#[repr(align(16))]
pub enum Outcome {
    Short = 3,
    Long = 4,
    Brief = 5,
    Number(u64) = 340,
    Text(usize, std::mem::MaybeUninit<usize>, usize) = 344,
    Other([u64; 13]) = 417,
    Success = 418,
}

#[cfg(not(test))]
mod hooks {
    use super::*;
    unsafe extern "Rust" {
        pub fn perp_rows(m: &Perps) -> View<'_, [i64; 3]>;
        pub fn spot_rows(m: &Spots) -> View<'_, [u64; 4]>;
        pub fn release(data: &mut [std::mem::MaybeUninit<u64>; 3]);
        pub fn lookup(users: &[u8; 232], address: Address) -> Option<&u64>;
        pub static DEFAULT: std::sync::LazyLock<u64>;
        pub fn margin(
            user: &u64,
            a: bool,
            b: bool,
            extra: usize,
            marks: &u64,
            house: &House,
        ) -> Summary;
        pub fn positions(data: &Perps, key: Address) -> &Perps;
        pub fn balances(data: &Spots, key: Address) -> &Spots;
    }
}
#[cfg(test)]
mod hooks;
struct View<'a, V>(Iter<'a, u32, V>);
// Keep the tree cursor advance out of line, as in both #115 loops.
#[inline(never)]
fn advance<'a, V>(
    it: &mut std::collections::btree_map::Iter<'a, u32, V>,
) -> Option<(&'a u32, &'a V)> {
    it.next()
}
#[inline(always)]
fn scan<V>(view: View<'_, V>) -> impl Iterator<Item = (&u32, &V)> {
    let View(mut cursor) = view;
    std::iter::from_fn(move || {
        #[cfg(baseline)]
        {
            cursor.next()
        }
        #[cfg(not(baseline))]
        match &mut cursor {
            Iter::Small(s) => s.next().map(|(k, v)| (k, v)),
            Iter::Large(t) => advance(t),
        }
    })
}
fn checked(s: String, bound: usize) -> Result<String, Outcome> {
    if s.len() > bound {
        Err(Outcome::Text(
            s.capacity(),
            std::mem::MaybeUninit::uninit(),
            s.len(),
        ))
    } else {
        Ok(s)
    }
}
const INVALID: u64 = u64::MAX / 20;
#[unsafe(no_mangle)]
pub fn modify(v: &mut Vault, a: Action, ctx: Context<'_>) -> Outcome {
    use Outcome::*;
    let Action {
        address,
        name,
        description,
        commission,
        lockup,
        convert,
        b5,
        b6,
        b7,
    } = a;
    if v.address != address {
        return Success;
    }
    if convert {
        if v.relation.kind != 0 {
            return Success;
        }
        let h = ctx.house;
        let summary = unsafe {
            let found = hooks::lookup(&h.users, v.address);
            let fallback = &*hooks::DEFAULT;
            hooks::margin(found.unwrap_or(fallback), true, true, 0, &h.marks, h)
        };
        if summary.exposure != 0 {
            return Success;
        }
        v.relation = Relation::empty(2);
    }
    if let Some(s) = name {
        let s = match checked(s, 100) {
            Ok(v) => v,
            Err(e) => return e,
        };
        if s.len() > 50 {
            return Long;
        }
        if s.len() < 3 {
            return Short;
        }
        v.name = s;
    }
    if let Some(s) = description {
        let s = match checked(s, 250) {
            Ok(v) => v,
            Err(e) => return e,
        };
        if s.len() < 10 {
            return Brief;
        }
        v.description = s;
    }
    if let Some(t) = lockup {
        if t >= INVALID {
            return Number(t);
        }
        if t > 4_000_000 {
            return Success;
        }
        v.lockup = t as f64;
    }
    if let Some(c) = commission {
        if c >= INVALID {
            return Number(c);
        }
        if c > 1000 {
            return Success;
        }
        v.commission = c as f64 / 10000.;
    }
    if let Some(x) = b5 {
        v.b5 = x
    }
    if let Some(x) = b6 {
        v.b6 = x
    }
    if let Some(x) = b7 {
        if v.relation.kind as u32 != 1 {
            return Success;
        }
        for (_, position) in
            scan(unsafe { hooks::perp_rows(hooks::positions(ctx.perps, v.address)) })
        {
            if position[0] != 0 {
                return Success;
            }
        }
        for (_, balance) in scan(unsafe { hooks::spot_rows(hooks::balances(ctx.spots, v.address)) })
        {
            if balance[1] | balance[3] != 0 {
                return Success;
            }
        }
        v.b7 = x;
    }
    Success
}
#[cfg(test)]
mod cases;
