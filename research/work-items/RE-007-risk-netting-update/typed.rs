#![allow(dead_code, unused_imports)]
#[path = "../RE-004-i3908-perp-and-spot-meta-wave2/assets_wave2.rs"]
mod assets;
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod map;
#[path = "../../../src/node115-risk-leverage-update/l1/src/lib.rs"]
pub mod notify;
#[path = "update.rs"]
mod update;
pub use assets::{Leverage, PerpMeta, margin_table_tier_lookup};
use indexmap::IndexMap;
use map::{Entry, L1Map};
use std::num::NonZeroU32;
type Users = IndexMap<[u8; 20], notify::Agg>;
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Position {
    leverage: Leverage,
    size: i64,
    opaque: u64,
    funding: [u64; 2],
    extra: u64,
    table: u32,
}
impl Position {
    fn divisor(&self) -> u32 {
        match self.leverage {
            Leverage::Cross(d) | Leverage::Isolated { leverage: d, .. } => d,
        }
    }
}
#[inline(never)]
fn transition(
    mut p: Position,
    price: u64,
    delta: i64,
    cash: i64,
    floor: i64,
    cap: u64,
) -> Option<(Position, i64)> {
    let (mode, divisor, acc) = match p.leverage {
        Leverage::Cross(q) => (0, q, 0),
        Leverage::Isolated { leverage, raw_usd } => (1, leverage, raw_usd),
    };
    let mut v = update::Position {
        mode,
        divisor,
        acc,
        size: p.size,
        opaque: p.opaque,
        mark: p.funding[0],
        clear: p.funding[1],
        rest: [p.extra, p.table as u64],
    };
    let result = unsafe { update::update(&mut v, price, delta, cash, floor, cap) };
    if unsafe { result.tag } == 2 {
        return None;
    }
    let out = unsafe { result.full };
    if let Leverage::Isolated {
        ref mut raw_usd, ..
    } = p.leverage
    {
        *raw_usd = out.position.acc;
    }
    p.size = out.position.size;
    p.funding = [out.position.mark, out.position.clear];
    Some((p, out.balance))
}
#[repr(C)]
pub struct Book {
    positions: L1Map<usize, Position>,
    count: u64,
    tail: [u64; 4],
}
#[repr(C)]
pub struct Context<'a> {
    key: [u8; 20],
    notify: Option<&'a mut Users>,
}
#[repr(C)]
pub struct Args<'a> {
    price: &'a u64,
    delta: &'a i64,
    floor: &'a i64,
    cap: &'a u64,
}
#[path = "../RE-004-i3908-b10-cap-count-scan-and-amount/harness/l1/src/qty.rs"]
pub mod qty;
use qty::SignedSz;
#[cfg(not(test))]
unsafe extern "Rust" {
    fn size_hook(users: &mut Users, user: [u8; 20], asset: usize, new: i64);
}
#[inline(never)]
fn on_change(users: &mut Users, user: [u8; 20], asset: usize, new: i64) {
    unsafe { size_hook(users, user, asset, new) }
}

#[inline(never)]
fn resize(
    asset: usize,
    old: i64,
    new: i64,
    count: &mut u64,
    totals: Option<&mut L1Map<usize, SignedSz>>,
    ctx: &mut Context,
) {
    if old == 0 && new != 0 {
        *count = count.saturating_add(1);
    }
    if new == 0 && old != 0 && *count > 0 {
        *count -= 1;
    }
    if let Some(t) = totals {
        let v = t.entry(asset).or_default();
        *v -= SignedSz(old).abs().signed();
        *v += SignedSz(new).abs().signed();
    }
    if let Some(users) = &mut ctx.notify {
        if new != old {
            on_change(users, ctx.key, asset, new)
        }
    }
}
impl Position {
    #[inline(always)]
    fn empty(leverage: Leverage) -> Self {
        Self {
            leverage,
            size: 0,
            opaque: 0,
            funding: [0; 2],
            extra: 0,
            table: 0,
        }
    }
    #[inline(always)]
    fn reset(&mut self, table: u32) {
        self.size = 0;
        self.opaque = 0;
        self.funding = [0; 2];
        self.extra = 0;
        self.table = table;
    }
}
#[inline(always)]
fn initial(asset: usize, state: &PerpMeta) -> Position {
    let mut row = Position::empty(assets::perp_default_leverage_420adb0(asset, state));
    let info = if asset / 10000 == state.pdi {
        state.universe.get(asset % 10000)
    } else {
        None
    };
    row.reset(info.unwrap().margin_table_id);
    row
}
pub fn position_slot(book: &mut Book, asset: usize) -> Entry<'_, usize, Position> {
    book.positions.entry(asset)
}

pub fn store(
    book: &mut Book,
    asset: usize,
    state: &PerpMeta,
    other: Option<&mut L1Map<usize, SignedSz>>,
    ctx: &mut Context,
    cash: &mut i64,
    args: &Args,
) {
    let (row, size, divisor) = match book.positions.entry(asset) {
        Entry::Occupied(e) => {
            let p = e.into_mut();
            let s = p.size;
            let d = p.divisor();
            (p, s, d)
        }
        Entry::Vacant(e) => {
            let value = initial(asset, state);
            (e.insert(value), 0, 0)
        }
    };
    let (new, balance) = transition(
        *row,
        *args.price,
        *args.delta,
        *cash,
        *args.floor,
        *args.cap,
    )
    .unwrap();
    *row = new;
    *cash = balance;
    let current = row.divisor();
    resize(asset, size, row.size, &mut book.count, other, ctx);
    if let Some(sink) = &mut ctx.notify {
        let key = ctx.key;
        if divisor == 0 || divisor != current {
            publish(sink, &key, asset, current)
        }
    }
}

#[inline(never)]
fn publish(sink: &mut Users, key: &[u8; 20], asset: usize, current: u32) {
    notify::update_leverage(sink, key, asset as u64, NonZeroU32::new(current).unwrap())
}

#[cfg(not(test))]
include!(env!("RISK_ALLOCATOR"));

#[cfg(test)]
use checks::size_hook;

#[cfg(test)]
mod checks {
    use super::*;
    use assets::{Map, MarginMode, PerpAssetInfo};
    use notify::{Agg, Pos, qtys::Ntl};
    use std::cell::RefCell;
    use std::mem::{offset_of, size_of};
    use std::panic::{AssertUnwindSafe, catch_unwind};
    thread_local! {static CHANGES:RefCell<Vec<(i64,u32)>>=const{RefCell::new(Vec::new())};}
    pub(super) unsafe fn size_hook(users: &mut Users, key: [u8; 20], asset: usize, new: i64) {
        assert_eq!((key, asset), ([9; 20], 0));
        let lev = users[&key].positions[&0].lev.get();
        CHANGES.with_borrow_mut(|c| c.push((new, lev)));
    }
    #[unsafe(no_mangle)]
    #[track_caller]
    fn report(_: u8) {
        panic!("unexpected report")
    }
    fn state(mode: MarginMode) -> PerpMeta {
        PerpMeta {
            universe: vec![PerpAssetInfo {
                pad00: [0; 24],
                margin_table_id: 12,
                margin_mode: mode,
                sz_decimals: 0,
                pad1e: [0; 2],
            }],
            pad18: [0; 3],
            margin_tables: Map::Small(Default::default()),
            pdi: 0,
            default_deduction: 0,
        }
    }
    #[test]
    fn niche_and_offsets() {
        assert_eq!(size_of::<Position>(), 64);
        assert_eq!(size_of::<Option<(Position, i64)>>(), 72);
        assert_eq!(offset_of!(Position, size), 16);
        assert_eq!(offset_of!(Position, funding), 32);
        assert_eq!(offset_of!(Position, table), 56);
        assert_eq!(offset_of!(Book, count), 32);
        assert_eq!(size_of::<Book>(), 72);
        assert_eq!(offset_of!(Context, notify), 24);
        for mode in [MarginMode::Normal, MarginMode::StrictIsolated] {
            let p = initial(0, &state(mode));
            assert_eq!((p.size, p.table, p.divisor()), (0, 12, 3));
            let (q, cash) = transition(p, 3, 2, 99, 0, 3).unwrap();
            match q.leverage {
                Leverage::Cross(_) => assert_eq!(cash, 93),
                Leverage::Isolated { raw_usd, .. } => assert_eq!((cash, raw_usd), (97, -4)),
            }
            let (r, cash) = transition(q, 3, -2, cash, 0, 3).unwrap();
            assert_eq!((r.size, cash), (0, 99));
        }
    }
    #[test]
    fn writeback() {
        for n in [0, 63, 64, 65] {
            let state = state(MarginMode::Normal);
            let book = || {
                let mut b = Book {
                    positions: L1Map::new(),
                    count: 0,
                    tail: [0; 4],
                };
                for k in 1..=n {
                    b.positions.insert(k, initial(0, &state));
                }
                b
            };
            let mut b = book();
            let mut cash = 99;
            let mut totals = L1Map::new();
            let mut users = Users::new();
            let pos = Pos {
                px: 1.try_into().unwrap(),
                lo: 30,
                hi: 30,
                cap: [0; 2],
                szi: 1,
                lev: 2.try_into().unwrap(),
            };
            users.insert(
                [9; 20],
                Agg {
                    positions: IndexMap::from([(0, pos)]),
                    total: Ntl(15),
                },
            );
            let run = |b: &mut Book,
                       users: &mut Users,
                       totals: &mut L1Map<usize, SignedSz>,
                       cash: &mut i64,
                       price: u64,
                       delta: i64| {
                let mut ctx = Context {
                    key: [9; 20],
                    notify: Some(users),
                };
                let args = Args {
                    price: &price,
                    delta: &delta,
                    floor: &0,
                    cap: &3,
                };
                catch_unwind(AssertUnwindSafe(|| {
                    store(b, 0, &state, Some(totals), &mut ctx, cash, &args)
                }))
                .is_ok()
            };
            assert!(!run(
                &mut b,
                &mut users,
                &mut totals,
                &mut cash,
                u64::MAX,
                2
            ));
            assert_eq!(b.positions.is_large(), n >= 64);
            assert_eq!(
                (
                    cash,
                    b.count,
                    b.positions.get(&0).unwrap().size,
                    totals.len()
                ),
                (99, 0, 0, 0)
            );
            assert_eq!(users[&[9; 20]].total.0, 15);
            assert!(CHANGES.take().is_empty());
            // A hit on the inserted row does not republish its unchanged divisor.
            assert!(run(&mut b, &mut users, &mut totals, &mut cash, 3, 2));
            assert_eq!(CHANGES.take(), [(2, 2)]);
            assert_eq!((cash, b.count, totals.get(&0).unwrap().0), (93, 1, 2));
            assert_eq!(users[&[9; 20]].total.0, 15);
            assert!(run(&mut b, &mut users, &mut totals, &mut cash, 3, 0));
            assert!(CHANGES.take().is_empty());
            assert!(run(&mut b, &mut users, &mut totals, &mut cash, 3, -2));
            assert_eq!(CHANGES.take(), [(0, 2)]);
            assert_eq!((cash, b.count, totals.get(&0).unwrap().0), (99, 0, 0));
            b = book();
            assert!(run(&mut b, &mut users, &mut totals, &mut cash, 3, -2));
            assert_eq!(CHANGES.take(), [(-2, 2)]);
            assert_eq!((cash, b.count, totals.get(&0).unwrap().0), (105, 1, 2));
            assert_eq!(users[&[9; 20]].positions[&0].lev.get(), 3);
            assert_eq!(users[&[9; 20]].total.0, 10);
        }
    }
    #[test]
    fn count_and_total_edges() {
        let mut ctx = Context {
            key: [0; 20],
            notify: None,
        };
        let mut count = u64::MAX;
        let mut totals = L1Map::new();
        totals.insert(0, SignedSz(i64::MAX));
        resize(0, 0, -1, &mut count, Some(&mut totals), &mut ctx);
        assert_eq!((count, totals.get(&0).unwrap().0), (u64::MAX, i64::MAX));
        count = 0;
        totals.insert(0, SignedSz(i64::MIN));
        resize(0, -1, 0, &mut count, Some(&mut totals), &mut ctx);
        assert_eq!((count, totals.get(&0).unwrap().0), (0, i64::MIN));
        totals.insert(0, SignedSz(5));
        assert!(
            catch_unwind(AssertUnwindSafe(|| resize(
                0,
                2,
                i64::MIN,
                &mut count,
                Some(&mut totals),
                &mut ctx
            )))
            .is_err()
        );
        assert_eq!(totals.get(&0).unwrap().0, 3);
        resize(0, 2, i64::MIN, &mut count, None, &mut ctx);
    }
}
