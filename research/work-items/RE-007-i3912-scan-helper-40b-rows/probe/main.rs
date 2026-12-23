//! Independently authored reconstruction (MIT) for research/work-items/RE-007-p15-scan-folds:
//! rayon 1.10.0 Producer::fold_with bodies of node 115 IndexMap scans.
//! Derived from the probe of RE-007-i3912-scan-bridge-helpers (itself src/node115-risk-deficit-scan
//! plus stand-in scans). Changes:
//! - rows2_all calls an out-of-line row2(k, user, value) as node 115 0x3914680 calls 0x38da9e0, and
//!   its Row2 type lives in the upstream state crate with a Vec::push user, so the fold reaches
//!   RawVec::grow_one through the GOT as node 115 does.
//! - rows4_all: the same shape for node 115 0x3915260 (closure 0x38d9ee0), rows of (User, L1Map).
//! - rows6_all: node 115 0x3914b40, the closure inlined (user filter, L1Map::get, nonzero value).
//! - codegen-units = 8 for this crate (9 in the derived probe): with rows6_all added, 9 inlines every
//!   fold into its helper; 8 keeps the folds out of line and leaves the other bodies unchanged.
//! - rows_all and rows5_all are attempts at node 115 0x3914040 and 0x3914880 that do NOT match
//!   (883 vs 980 B and 737 vs 701 B; see the packet README); kept because they are part of the
//!   build that produced the matched bodies.
//! The closure bodies, row fields and map value types are stand-ins of the observed sizes; the
//! closure bodies themselves (node 115 0x38da9e0, 0x38d9ee0) are not compared.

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
    pub use state::{Acct, Res, Row};
    use std::collections::BTreeSet;

    pub struct Env<'a> {
        pub set: &'a BTreeSet<User>,
        pub all: &'a bool,
        pub o: &'a (u64, u32),
        pub x: &'a u64,
        pub y: &'a u64,
    }

    #[inline(never)]
    pub fn res(a: &Acct, o: &(u64, u32), user: &User, x: &u64, f: &[u64; 6], y: &u64) -> Option<Res> {
        if a.a[0] == o.0 { return None; }
        Some(Res { items: vec![[*x; 9]; user[0] as usize], a: o.1 as u64, b: Some(f[0] + *y), rest: [a.a[1]; 4] })
    }

    pub fn rows_all(states: &IndexMap<User, Acct>, set: &BTreeSet<User>, all: &bool, o: &(u64, u32), x: &u64, y: &u64) -> Vec<Row> {
        let find = |user: &User, a: &Acct| {
            let set = set;
            if !*all && !set.contains(user) {
                return None;
            }
            let o = *o;
            res(a, &o, user, x, &a.f, y)
        };
        states
            .par_iter()
            .filter_map(|(user, a)| {
                let entry = (*user, a);
                let r = find(&entry.0, entry.1)?;
                Some((entry.0, r))
            })
            .collect()
    }

    pub use state::{Held, L1Map, Row2, Row4, Row5, Row6};

    #[inline(never)]
    pub fn collect_rows<I: Iterator<Item = Option<[u64; 9]>>>(it: I) -> Option<Vec<[u64; 9]>> {
        it.collect()
    }

    pub fn rows6_all(states: &IndexMap<User, state::Lots>, me: &User, key: &u64, x: &u64) -> Vec<Row6> {
        let find = |user: &User, m: &state::Lots| {
            if *user == *me {
                return None;
            }
            let k = *key;
            let a = m.m.get(&k)?.a?;
            Some(Row6 { user: *user, x: *x, a })
        };
        states
            .par_iter()
            .filter_map(|(user, m)| {
                let entry = (*user, m);
                find(&entry.0, entry.1)
            })
            .collect()
    }

    pub fn rows5_all(states: &IndexMap<User, Held>) -> Vec<Row5> {
        states
            .par_iter()
            .filter_map(|(user, h)| {
                let v = collect_rows(
                    h.m.iter().map(|(k, v)| if v[0] > *k { Some([*k, v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7]]) } else { None }),
                );
                v.map(|v| (*user, v))
            })
            .collect()
    }


    #[inline(never)]
    pub fn row4(k: &u64, user: &User, v: &[u64; 10]) -> Option<Row4> {
        if v[0] == *k { return None; }
        let d: std::collections::VecDeque<(u64, u64)> = v.iter().map(|a| (*a, *k)).collect();
        Some((*user, L1Map::Small(d)))
    }

    pub fn rows4_all(states: &IndexMap<User, [u64; 10]>, k: &u64) -> Vec<Row4> {
        states.par_iter().filter_map(|(user, v)| row4(k, user, v)).collect()
    }


    #[inline(never)]
    pub fn row2(k: &u64, user: &User, v: &[u64; 10]) -> Option<Row2> {
        let x: Vec<[u64; 2]> = v.iter().filter(|a| **a > *k).map(|a| [*a, a.wrapping_mul(*k)]).collect();
        if x.len() > 8 { return None; }
        let items = if x.is_empty() { None } else { Some(x) };
        Some(Row2 { user: *user, items, rest: [v[0], v[9]] })
    }

    pub fn rows2_all(states: &IndexMap<User, [u64; 10]>, k: &u64) -> Vec<Row2> {
        states.par_iter().filter_map(|(user, v)| row2(k, user, v)).collect()
    }
}



use std::hint::black_box;
fn main() {
    black_box(state::push_row as fn(_, _));
    black_box(state::push_row2 as fn(_, _));
    black_box(state::push_row3 as fn(_, _));
    black_box(state::push_row4 as fn(_, _));
    black_box(state::push_row5 as fn(_, _));
    black_box(state::push_row6 as fn(_, _));
    let args: Option<(
        &indexmap::IndexMap<state::User, state::Account>,
        &scan::Params,
        &state::am::Oracle,
        &state::margin_resolver::Store,
    )> = black_box(None);
    if let Some((s, p, o, st)) = args {
        println!("{} {}", scan::deficits_all(s, p, o, st).len(), 0);
        let e: &scan::Env = black_box(&*Box::leak(Box::new(scan::Env { set: black_box(&*Box::leak(Box::new(Default::default()))), all: &true, o: &(1, 2), x: &3, y: &4 })));
        let am: &indexmap::IndexMap<state::User, state::Acct> = black_box(&*Box::leak(Box::new(indexmap::IndexMap::new())));
        println!("{}", scan::rows_all(am, e.set, e.all, e.o, e.x, e.y).len());
        let m: &indexmap::IndexMap<state::User, [u64; 10]> = black_box(&*Box::leak(Box::new(indexmap::IndexMap::new())));
        println!("{}", scan::rows2_all(m, &black_box(5)).len());
        println!("{}", scan::rows4_all(m, &black_box(6)).len());
        let hm: &indexmap::IndexMap<state::User, state::Held> = black_box(&*Box::leak(Box::new(indexmap::IndexMap::new())));
        println!("{}", scan::rows5_all(hm).len());
        let lm: &indexmap::IndexMap<state::User, state::Lots> = black_box(&*Box::leak(Box::new(indexmap::IndexMap::new())));
        println!("{}", scan::rows6_all(lm, &[1; 20], &black_box(2), &black_box(3)).len());
    }
}
