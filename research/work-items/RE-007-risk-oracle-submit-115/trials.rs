// SPDX-License-Identifier: MIT
//! Exercise the exact caller with locally constructed Rust values.
use super::*;
use books::{Map, OracleKind, Special};
use margin_resolver::{CustomTables, StoredTable};
use margin_tiers::{TierRow, TierStorage};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::mem::{offset_of, size_of};
use std::num::NonZeroU8;
use std::panic::{catch_unwind, AssertUnwindSafe};

const _: () = {
    assert!(size_of::<Stamp>() == 12 && size_of::<Option<Stamp>>() == 12);
    assert!(size_of::<Key>() == 16 && size_of::<(Key, u64)>() == 24);
    assert!(size_of::<(Key, Row)>() == 72 && offset_of!(Row, 0) == 0);
    assert!(size_of::<Quote>() == 24 && offset_of!(Quote, 0) == 8 && offset_of!(Quote, 1) == 0);
    assert!(size_of::<(Address, Quote)>() == 48);
    assert!(offset_of!(Oracle, 1) == 32 && offset_of!(Oracle, 2) == 64);
    assert!(size_of::<Entry<'static, Key, Row>>() == 48 && size_of::<Error>() == 120);
    assert!(size_of::<Asset>() == 32 && offset_of!(Asset, 1) == 24);
    assert!(size_of::<Resolved<'static>>() == 32 && offset_of!(Resolved<'static>, tiers) == 16);
    assert!(size_of::<TierRow>() == 32 && offset_of!(TierRow, leverage) == 24);
    assert!(size_of::<(u64, TierRow)>() == 40);
};

type Token = (u8, usize, u8);
pub(super) fn token(k: Key) -> Token {
    match k {
        Key::Special(s) => (0, 0, s as u8),
        Key::Perp(i, t) => (1, i, t as u8),
    }
}
#[derive(Debug, Eq, PartialEq)]
pub(super) enum Event {
    Policy(Token, (usize, u8)),
    Table(u32),
    Discard(usize),
    Entry(Token),
    Ensure(Stamp),
    Write(Address, Quote),
    Cooldown(Address, Stamp),
}
thread_local! {static TRACE: RefCell<Vec<Event>> = const {RefCell::new(Vec::new())};}
pub(super) fn log(event: Event) {
    TRACE.with_borrow_mut(|x| x.push(event));
}
fn take() -> Vec<Event> {
    TRACE.with_borrow_mut(std::mem::take)
}

type Submit = fn(&mut Oracle, usize, &Stamp, &Address, Map<Key, u64>, &Meta);
const IDS: [u32; 6] = [0, 49, 50, 51, 52, 53];
fn meta(tree: bool) -> Meta {
    let tables = [50, 51, 52, 53].map(|id| {
        let mut rows = VecDeque::new();
        if id % 2 != 0 {
            for i in 0..192 {
                rows.push_back((
                    i,
                    TierRow {
                        prefix: [0; 2],
                        deduction: 0,
                        leverage: NonZeroU8::new(32 - (i % 30) as u8).unwrap(),
                    },
                ));
            }
        }
        let tiers = if id < 52 {
            TierStorage::Flat(rows)
        } else {
            TierStorage::Tree(rows.into_iter().collect())
        };
        (
            id,
            StoredTable {
                name: format!("custom{id}"),
                tiers,
                metadata: 0,
            },
        )
    });
    let custom = if tree {
        CustomTables::Tree(tables.into())
    } else {
        CustomTables::Flat(tables.into())
    };
    Meta(
        IDS.map(|id| Asset([0; 3], id, 0)).into(),
        Store {
            prefix: [0; 6],
            custom,
            unknown: 0,
            default_metadata: 42,
        },
    )
}
fn oracle(mode: u8, tree: bool) -> Oracle {
    Oracle(L1Map::new(), L1Map::new(), policy::scenario(mode, tree))
}
fn stamp(s: &str) -> Stamp {
    Stamp::parse_from_str(s, "%Y-%m-%d %H:%M:%S%.f").unwrap()
}
fn prices(rows: &[(Key, u64)], tree: bool) -> Map<Key, u64> {
    if tree {
        Map::Tree(rows.iter().copied().collect())
    } else {
        let mut d = VecDeque::with_capacity(rows.len() + 2);
        if let Some((first, rest)) = rows.split_first() {
            d.push_front(*first);
            d.extend(rest.iter().copied());
            if !rest.is_empty() {
                assert!(!d.as_slices().1.is_empty());
            }
        }
        Map::Small(d)
    }
}
fn quotes(n: usize) -> Vec<(Key, u64)> {
    use OracleKind::*;
    let mut rows = vec![
        (Key::Special(Special::UsdtUsdcPx), 0),
        (Key::Special(Special::NativePx), 1),
    ];
    for id in [
        0,
        1,
        2,
        3,
        4,
        5,
        6,
        9_999,
        10_000,
        10_001,
        10_005,
        usize::MAX,
    ] {
        for kind in [Spot, Mark, ExternalPerp] {
            rows.push((Key::Perp(id, kind), u64::MAX - rows.len() as u64));
        }
    }
    for i in 0..n.saturating_sub(rows.len()) {
        rows.push((Key::Perp(20_000 + i, Mark), i as u64));
    }
    rows.sort_unstable_by_key(|row| row.0);
    rows.truncate(n);
    rows
}
fn expected(rows: &[(Key, u64)], mode: u8, who: Address, now: Stamp) -> Vec<Event> {
    let mut want = Vec::new();
    for &(k, p) in rows {
        let t = token(k);
        let chosen = if t == (1, 0, 0) { (23, 2) } else { (7, mode) };
        want.push(Event::Policy(t, chosen));
        if t.0 == 1 {
            let idx = t.1 - (t.1 / 10_000) * 10_000;
            want.push(if idx >= IDS.len() {
                Event::Discard(t.1)
            } else {
                Event::Table(IDS[idx])
            });
        }
        want.extend([
            Event::Entry(t),
            Event::Ensure(now),
            Event::Write(who, Quote(now, p)),
        ]);
    }
    want.push(Event::Cooldown(who, now));
    want
}

fn trial(f: Submit, n: usize, tree: bool, custom_tree: bool, mode: u8) -> usize {
    let mut o = oracle(mode, tree);
    let meta = meta(custom_tree);
    let mut rows = quotes(n);
    let first = stamp("1969-12-31 23:59:59.999");
    let later = stamp("2024-01-01 00:00:02.999");
    let a = [0x5a; 20];
    let mut b = a;
    b[19] = 0x7f;
    for (pass, (who, now)) in [(a, first), (b, later), (a, later)].into_iter().enumerate() {
        if pass != 0 {
            for row in &mut rows {
                row.1 = row.1.wrapping_add(1);
            }
        }
        f(&mut o, usize::MAX, &now, &who, prices(&rows, tree), &meta);
        assert_eq!(take(), expected(&rows, mode, who, now));
        assert_eq!(o.0.len(), n);
        assert_eq!(o.0.is_large(), n > 64);
        assert_eq!(o.1.get(&who), Some(&now));
        assert_eq!(o.1.len(), if pass == 0 { 1 } else { 2 });
        for &(key, price) in &rows {
            let row = o.0.get(&key).unwrap();
            assert_eq!(row.0.get(&who), Some(&Quote(now, price)));
            assert_eq!((row.1, row.2, row.3), (3000, 10_512_000, 0));
            if pass == 2 {
                assert_eq!(row.0.get(&b), Some(&Quote(later, price.wrapping_sub(1))));
                assert_eq!(row.0.len(), 2);
            }
        }
    }
    3 * n
}
fn many_signers(f: Submit) {
    let mut o = oracle(2, false);
    let m = meta(true);
    let now = stamp("2024-01-01 00:00:02.999");
    let rows = [(Key::Perp(10_001, OracleKind::Mark), u64::MAX)];
    for signer in 0..=65 {
        f(&mut o, 0, &now, &[signer; 20], prices(&rows, false), &m);
        assert_eq!(take(), expected(&rows, 2, [signer; 20], now));
    }
    let row = o.0.get(&rows[0].0).unwrap();
    assert_eq!(row.2, 568_022_400);
    assert!(row.0.is_large() && o.1.is_large());
    for signer in 0..=65 {
        assert_eq!(o.1.get(&[signer; 20]), Some(&now));
        assert_eq!(row.0.get(&[signer; 20]), Some(&Quote(now, u64::MAX)));
    }
}
fn unwind(f: Submit, tree: bool) {
    let mut m = meta(tree);
    m.0[0].1 = 999;
    let rows = quotes(128);
    let now = stamp("2024-01-01 00:00:00");
    let who = [12; 20];
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let mut counts = Vec::with_capacity(4);
    for _ in 0..4 {
        {
            let mut o = oracle(0, tree);
            let res = catch_unwind(AssertUnwindSafe(|| {
                f(&mut o, 0, &now, &who, prices(&rows, tree), &m)
            }));
            assert!(res.is_err());
            let events = take();
            let mut want = expected(&rows[..2], 0, who, now);
            want.pop();
            want.push(Event::Policy((1, 0, 0), (23, 2)));
            want.push(Event::Table(999));
            assert_eq!(events, want);
            assert!(o.1.is_empty());
            assert_eq!(o.0.len(), 2);
        }
        counts.push(allocator::live());
    }
    std::panic::set_hook(previous);
    assert!(counts.windows(2).all(|w| w[0] == w[1]));
}
pub fn exercise(f: Submit) {
    let mut writes = 0;
    let mut calls = 0;
    for n in [0, 1, 2, 3, 31, 32, 63, 64, 65, 257] {
        for tree in [false, true] {
            for other in [false, true] {
                for mode in 0..3 {
                    writes += trial(f, n, tree, other, mode);
                    calls += 3;
                }
            }
        }
    }
    many_signers(f);
    unwind(f, false);
    unwind(f, true);
    println!(
        "calls={} writes={} empty=36 unwind=8",
        calls + 66,
        writes + 66
    );
}
