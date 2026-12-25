//! Independently authored reconstruction (MIT) for research/work-items/RE-007-i3912-scan-bridge-helpers:
//! rayon 1.10.0 bridge_producer_consumer::helper bodies of node 115 0x3ebf5a0, 0x3ebf870, 0x3ebfb40, 0x3ec0620, 0x3ec18c0 and 0x3ec1a20.
//! Derived unchanged from src/node115-risk-deficit-scan (RE-007-node115-risk-deficit-scan), whose
//! deficits_all reproduces the registered helper 0x3ebf2d0, plus four stand-in scans with the same
//! shape: IndexMap par_iter, filter_map, collect into a Vec of rows.
//! - rows_all: buckets of IndexMap<User, Account> (0x98 bytes), 104-byte rows with a Vec of 72-byte
//!   plain elements at 0x18 (node 115 0x3ebf5a0, reached from the L1Map collect 0x3c6d940).
//! - rows2_all: buckets of 0x70 bytes, 64-byte rows with an Option<Vec<16-byte>> at 0x18 (node 115
//!   0x3ebf870, reached from the L1Map collect 0x3c6dac0).
//! - users_all: buckets of 0x70 bytes, 20-byte rows without drop (node 115 0x3ebfb40, reached from
//!   the L1Map collect 0x3c6d7b0); its temporary vector keeps the fold out of line.
//! - rows3_all: buckets of 0x70 bytes, 56-byte rows (key, enum of Vec<16-byte> or BTreeMap at 0x18)
//!   (node 115 0x3ec0620, reached from the L1Map collect 0x3c6e0e0); the row drop stays out of line.
//! The closures, row fields other than the vector, and map value types are stand-ins of the observed
//! sizes; the helpers only depend on the bucket stride, the row size and the row drop. The folds they
//! call (node 115 0x3914040, 0x3914680) are not compared.
//! Module `sweep`: two parallel for_each passes over IndexMap values that update one field of each
//! value in place (node 115 0x3ec18c0: buckets of 0x98 bytes, field at value offset 0x28, driver
//! 0x44732a0; 0x3ec1a20: buckets of 0x70 bytes, field at value offset 0x20, bridge 0x3ddbb40 called from
//! 0x3bfa110). The loop calls one out-of-line function (node 115 0x3674a40) with the field and a u32
//! that the closure captures by reference; it rebuilds an enum whose niche is the capacity of a Vec of
//! 24-byte elements, the other variant a BTreeMap. Value types, field names and the body of
//! `retain_since` are stand-ins of the observed sizes and offsets; `retain_since` is not compared.
//! A third pass (node 115 0x3ec0880: buckets of 0x98 bytes, value at 0, key at 0x80) calls one
//! out-of-line function (node 115 0x3cea900) with the value, the key by value and one captured
//! reference. The key is copied to the stack before each call, so the callee does not leave its key
//! argument read-only; `mark_since` lets it escape through black_box for that reason. Its body is a
//! stand-in and is not compared.
//! Build device: codegen-units = 8 for this crate (13 in the source crate). With the five scans and the two sweeps, the
//! other counts tried (1 to 7, 9 to 14, 16, 20, 24, 32; sweep in the packet offline.log) give different
//! inlining in these helpers.
//! Module `nest` (added for research/work-items/RE-002-node115-rayon-nested-for-each-helper, otherwise this file is
//! the RE-007-i3912-scan-bridge-helpers probe unchanged): two parallel for_each passes over a slice of 0x510-byte
//! elements (repr(C): a Mark at +0, IndexMap<User, Keyed> at +0x60) that run sweep::mark_keyed on each element map with
//! the element Mark. Its recursive bridge_producer_consumer::helper is 438 bytes (node 115 0x5b3a780 and 0x5b3cc30).

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub mod scan {
    use indexmap::IndexMap;
    use rayon::prelude::*;
    use state::am::{Deficit, Oracle};
    use state::margin_resolver::Store;
    use state::margin_user_state::MarginRequirement;
    use state::{Account, User};
    use std::num::NonZeroU8;

    pub struct Params {
        pub req: MarginRequirement,
        pub cap: NonZeroU8,
    }

    /// Stand-in for UserState::margin_deficits (node 115 0x3beb390, registered by
    /// RE-007-node115-margin-folds). In node 115 the fold calls it with a direct rel32 call, so
    /// it is local to the fold's crate; here it is a local function that delegates to the
    /// clearinghouse model in the upstream crate. Its own body is not compared.
    #[inline(never)]
    pub fn deficits(
        account: &Account,
        user: &User,
        req: MarginRequirement,
        cap: NonZeroU8,
        o: &Oracle,
        st: &Store,
    ) -> Vec<Deficit> {
        account.state.margin_deficits(user, req, cap, o, st)
    }

    pub fn deficits_all(
        states: &IndexMap<User, Account>,
        p: &Params,
        o: &Oracle,
        st: &Store,
    ) -> Vec<(User, Vec<Deficit>)> {
        let find = |user: &User, account: &Account| deficits(account, user, p.req, p.cap, o, st);
        states
            .par_iter()
            .filter_map(|(user, account)| {
                let entry = (*user, account);
                let d = find(&entry.0, entry.1);
                if d.is_empty() {
                    None
                } else {
                    Some((entry.0, d))
                }
            })
            .collect()
    }
    #[repr(C)]
    pub struct Row {
        pub user: User,
        pub items: Vec<[u64; 9]>,
        pub rest: [u64; 7],
    }

    pub fn rows_all(states: &IndexMap<User, Account>, p: &Params, o: &Oracle, st: &Store) -> Vec<Row> {
        states
            .par_iter()
            .filter_map(|(user, account)| {
                let d = deficits(account, user, p.req, p.cap, o, st);
                let v: Vec<[u64; 9]> = d.iter().filter(|x| x.value < 0).map(|x| [x.value as u64, x.asset.unwrap_or(7), 0, 1, 2, 3, 4, 5, x.user[0] as u64]).collect();
                if v.is_empty() { None } else { Some(Row { user: *user, items: v, rest: [d.len() as u64; 7] }) }
            })
            .collect()
    }
    #[repr(C)]
    pub struct Row2 {
        pub user: User,
        pub items: Option<Vec<[u64; 2]>>,
        pub rest: [u64; 2],
    }

    pub fn rows2_all(states: &IndexMap<User, [u64; 10]>, k: &u64) -> Vec<Row2> {
        states
            .par_iter()
            .filter_map(|(user, v)| {
                let x: Vec<[u64; 2]> = v.iter().filter(|a| **a > *k).map(|a| [*a, a.wrapping_mul(*k)]).collect();
                if x.len() > 8 { return None; }
                let items = if x.is_empty() { None } else { Some(x) };
                Some(Row2 { user: *user, items, rest: [v[0], v[9]] })
            })
            .collect()
    }

    pub enum Kept {
        Pairs(Vec<[u64; 2]>),
        Map(std::collections::BTreeMap<u64, u64>),
    }
    #[repr(C)]
    pub struct Row3 {
        pub user: User,
        pub kept: Kept,
    }

    pub fn rows3_all(states: &IndexMap<User, [u64; 10]>, k: &u64) -> Vec<Row3> {
        states
            .par_iter()
            .filter_map(|(user, v)| {
                let x: Vec<[u64; 2]> = v.iter().filter(|a| **a > *k).map(|a| [*a, a.wrapping_mul(*k)]).collect();
                if x.is_empty() {
                    return None;
                }
                let kept = if x.len() > 4 { Kept::Map(x.iter().map(|a| (a[0], a[1])).collect()) } else { Kept::Pairs(x) };
                Some(Row3 { user: *user, kept })
            })
            .collect()
    }

    pub fn users_all(states: &IndexMap<User, [u64; 10]>, k: &u64) -> Vec<User> {
        states
            .par_iter()
            .filter_map(|(user, v)| {
                let x: Vec<[u64; 2]> = v.iter().filter(|a| **a > *k).map(|a| [*a, a.wrapping_mul(*k)]).collect();
                if x.len() > 3 && user[0] != 0 { Some(*user) } else { None }
            })
            .collect()
    }
}



pub mod sweep {
    use indexmap::IndexMap;
    use rayon::prelude::*;
    use std::collections::BTreeMap;

    pub type User = [u8; 20];

    pub enum Recent {
        Few(Vec<[u64; 3]>),
        Many(BTreeMap<u64, [u64; 2]>),
    }

    #[inline(never)]
    pub fn retain_since(r: &mut Recent, t: u32) {
        let t = t as u64;
        let next = match r {
            Recent::Few(v) => Recent::Few(v.iter().filter(|e| e[0] >= t).copied().collect()),
            Recent::Many(m) => {
                let kept: BTreeMap<u64, [u64; 2]> = m.range(t..).map(|(k, v)| (*k, *v)).collect();
                if kept.len() < 8 {
                    Recent::Few(kept.iter().map(|(k, v)| [*k, v[0], v[1]]).collect())
                } else {
                    Recent::Many(kept)
                }
            }
        };
        *r = next;
    }

    #[repr(C)]
    pub struct Small {
        pub head: [u64; 4],
        pub recent: Recent,
        pub tail: [u64; 2],
    }

    #[repr(C)]
    pub struct Large {
        pub head: [u64; 5],
        pub recent: Recent,
        pub tail: [u64; 6],
    }

    pub fn retain_small(m: &mut IndexMap<User, Small>, t: u32) {
        m.par_values_mut().for_each(|v| retain_since(&mut v.recent, t));
    }

    pub fn retain_large(own: &mut Recent, m: &mut IndexMap<User, Large>, t: u32) {
        retain_since(own, t);
        m.par_values_mut().for_each(|v| retain_since(&mut v.recent, t));
    }

    pub struct Mark {
        pub at: u64,
        pub by: User,
    }

    #[inline(never)]
    pub fn mark_since(r: &mut Recent, user: User, m: &Mark) {
        if *std::hint::black_box(&user) == m.by {
            retain_since(r, m.at as u32);
        }
    }

    #[repr(C)]
    pub struct Keyed {
        pub recent: Recent,
        pub tail: [u64; 11],
    }

    pub fn mark_keyed(map: &mut IndexMap<User, Keyed>, m: &Mark) {
        map.par_iter_mut().for_each(|(k, v)| mark_since(&mut v.recent, *k, m));
    }
}

pub mod grades {
    use rayon::prelude::*;

    pub type User = [u8; 20];
    pub const SKIP: User = [0xfe; 20];

    pub type Entry = (User, [u64; 7]);

    pub struct Ctx {
        pub head: [u64; 11],
        pub lim: [u64; 3],
        pub n: usize,
    }

    pub struct Grade {
        pub tag: u8,
        pub val: u8,
        pub x: u64,
        pub lo: u64,
        pub mid: u64,
        pub hi: u64,
    }

    #[inline(never)]
    pub fn grade(v: &[u64; 7], lim: &[u64; 3], n: usize) -> Grade {
        let x = v.iter().fold(v[n % 9], |a, b| a.wrapping_mul(31) ^ b);
        let tag = (x & 3) as u8;
        Grade { tag, val: (x >> 8) as u8, x, lo: lim[0], mid: lim[1], hi: lim[2] }
    }

    pub type Row = (User, u8, u8);

    pub fn grades_of(entries: &[Entry], pairs: Vec<(&User, &[u64; 7])>, ctx: &Ctx) -> (Vec<Row>, Vec<Row>) {
        let f = |(k, v): (&User, &[u64; 7])| -> Option<Row> {
            let g = grade(v, &ctx.lim, ctx.n);
            let (a, b) = if g.tag != 0 {
                (g.tag, g.val)
            } else {
                let c = if g.x > g.hi { 0u8 } else if g.x > g.mid { 3 } else if g.x > g.lo { 2 } else { 1 };
                if *k == SKIP {
                    return None;
                }
                match c {
                    0 => (0, (g.x >= 1_000_000) as u8),
                    1 => (1, 0),
                    _ => return None,
                }
            };
            Some((*k, a, b))
        };
        let a = entries.par_iter().map(|(k, v)| (k, v)).filter_map(f).collect();
        let b = pairs.into_par_iter().filter_map(f).collect();
        (a, b)
    }
}


pub mod nest {
    use rayon::prelude::*;
    use indexmap::IndexMap;
    use crate::sweep::{Keyed, Mark, User, mark_keyed};

    #[repr(C)]
    pub struct Outer {
        pub mark: Mark,
        pub head: [u64; 8],
        pub map: IndexMap<User, Keyed>,
        pub tail: [u64; 141],
    }

    pub fn nest_a(v: &mut [Outer]) {
        v.par_iter_mut().for_each(|e| mark_keyed(&mut e.map, &e.mark));
    }

    pub fn nest_b(v: &mut [Outer]) {
        v.par_iter_mut().for_each(|e| mark_keyed(&mut e.map, &e.mark));
    }
}
use std::hint::black_box;
fn main() {
    println!("{}", std::mem::size_of::<nest::Outer>());
    let n: Option<&mut [nest::Outer]> = black_box(None);
    if let Some(n) = n { nest::nest_a(n); }
    let n2: Option<&mut [nest::Outer]> = black_box(None);
    if let Some(n2) = n2 { nest::nest_b(n2); }
    black_box(state::push_row as fn(_, _));
    let args: Option<(
        &indexmap::IndexMap<state::User, state::Account>,
        &scan::Params,
        &state::am::Oracle,
        &state::margin_resolver::Store,
    )> = black_box(None);
    if let Some((s, p, o, st)) = args {
        println!("{} {}", scan::deficits_all(s, p, o, st).len(), scan::rows_all(s, p, o, st).len());
        let m: &indexmap::IndexMap<state::User, [u64; 10]> = black_box(&*Box::leak(Box::new(indexmap::IndexMap::new())));
        println!("{}", scan::rows2_all(m, &black_box(5)).len());
        println!("{}", scan::users_all(m, &black_box(6)).len());
        println!("{}", scan::rows3_all(m, &black_box(7)).len());
    }
    let t: u32 = black_box(3);
    let a: Option<&mut indexmap::IndexMap<sweep::User, sweep::Small>> = black_box(None);
    if let Some(a) = a {
        sweep::retain_small(a, t);
    }
    let b: Option<(&mut sweep::Recent, &mut indexmap::IndexMap<sweep::User, sweep::Large>)> = black_box(None);
    if let Some((own, b)) = b {
        sweep::retain_large(own, b, t);
    }
    let c: Option<(&mut indexmap::IndexMap<sweep::User, sweep::Keyed>, &sweep::Mark)> = black_box(None);
    if let Some((c, m)) = c {
        sweep::mark_keyed(c, m);
    }
    let g: Option<(&[grades::Entry], Vec<(&grades::User, &[u64; 7])>, &grades::Ctx)> = black_box(None);
    if let Some((e, p, c)) = g {
        let (a, b) = grades::grades_of(e, p, c);
        println!("{} {}", a.len(), b.len());
    }
}
