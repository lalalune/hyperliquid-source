//! Test-only providers for the dispatch boundaries. The driver itself is unchanged.
use super::*;
use std::cell::RefCell;
use std::collections::BTreeMap;

#[derive(Default)]
struct Fixture {
    rows: Rows,
    large: bool,
    primary: u64,
    markets: Vec<u64>,
    seen: Vec<(i32, u64, Option<u64>)>,
    reports: Vec<u32>,
    queried: Vec<(i32, u32)>,
}
thread_local! {static FX:RefCell<Fixture>=RefCell::new(Fixture::default());}
fn with<R>(f: impl FnOnce(&mut Fixture) -> R) -> R {
    FX.with_borrow_mut(f)
}
pub(super) unsafe fn get_primary(_: &Primary, date: i32, n: u32) -> u64 {
    with(|f| {
        f.queried.push((date, n));
        f.primary
    })
}
pub(super) unsafe fn get_market(m: &Market, date: i32, n: u32) -> u64 {
    with(|f| {
        f.queried.push((date, n));
        f.markets.push(m.id);
        m.head[0]
    })
}
pub(super) unsafe fn report_overflow(kind: u8, loc: &'static std::panic::Location) {
    assert_eq!(kind, 0);
    with(|f| f.reports.push(loc.line()))
}
pub(super) unsafe fn select_rows((groups, ctx): Input) -> Rows {
    assert_eq!(groups.as_ptr(), ctx.0.groups.as_ptr());
    with(|f| {
        f.seen.push((*ctx.1, *ctx.2, *ctx.3));
        std::mem::take(&mut f.rows)
    })
}
pub(super) unsafe fn collect_map(input: Rows) -> Grouped {
    if with(|f| f.large) {
        Map::Large(input.into_iter().collect())
    } else {
        Map::Small(input.into())
    }
}
// All keys deliberately collide to check address equality and repeated rows.
pub(super) unsafe fn compute_hash(_: u64, _: u64, _: &Address) -> u64 {
    0
}
#[cfg(not(upper))]
static INDEX: [usize; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
#[cfg(not(upper))]
pub(super) unsafe fn locate(_: &Table, h: u64, q: EqBy) -> Option<Found> {
    q.1.iter()
        .position(|b| b.hash == h && b.key == *q.0)
        .map(|i| Found::from(&INDEX[i]))
}
#[cfg(not(upper))]
pub(super) unsafe fn ensure(p: Position<'_>) -> &mut User {
    match p {
        Position::Taken(t) => {
            let i = INDEX
                .iter()
                .position(|p| std::ptr::eq(p, t.found.as_ptr()))
                .unwrap();
            &mut t.cells[i].u
        }
        Position::Available(v) => {
            v.cells.push(Bucket {
                key: v.address,
                hash: v.hash,
                u: User::default(),
            });
            &mut v.cells.last_mut().unwrap().u
        }
    }
}
fn time(day: i32, seconds: u32) -> Time {
    Time {
        day,
        seconds,
        nanos: 99,
    }
}
fn state() -> State {
    with(|f| *f = Fixture::default());
    State {
        head: [0; 0x60],
        now: time(1, 60),
        pad: [0; 20],
        base: Primary {
            has: 0,
            token: 7,
            opaque: [0; 0x500],
        },
        fee: Map::default(),
        collected: Map::default(),
        p1: [0; 0x7c0 + DELTA - 0x5d0],
        markets: Vec::new(),
        p2: [0; 0x884 - 0x7d8],
        double: false,
        users: Owners {
            cells: Vec::new(),
            seed: [0; 2],
            #[cfg(not(upper))]
            indices: Table {
                control: std::ptr::NonNull::dangling(),
                mask: 0,
                free: 0,
                len: 0,
            },
            #[cfg(upper)]
            indices: Table::new(),
        },
        p3: [0; 0x968 - 0x8d0],
        groups: vec![[7; 12]],
        p4: [0; 0xb9a - 0x980],
        mode: 0,
    }
}
fn market_fixture(id: u64, value: u64) -> Market {
    Market {
        head: [value; 10],
        id,
        tail: [0; 0x510 - 0x58],
    }
}
#[test]
fn signed_day_or_minute_gate() {
    for (mode, last, now, expected) in [
        (0, time(-1, 59), time(0, 59), true),
        (1, time(0, 0), time(0, 3600), false),
        (3, time(7, 0), time(-1, 0), false),
        (2, time(0, 0), time(7, 59), false),
        (2, time(3, 59), time(3, 60), true),
        (2, time(5, 3600), time(5, 3599), true),
        (2, time(5, 3659), time(4, 3600), false),
    ] {
        let mut s = state();
        s.mode = mode;
        s.now = now;
        driver(&mut s, &last);
        with(|f| {
            assert_eq!(f.queried.len(), usize::from(expected));
            assert_eq!(f.seen.len(), usize::from(expected))
        });
    }
}
#[test]
fn conditional_lookup_and_market_filter() {
    for large in [false, true] {
        for mode in [0, 2] {
            for (has, token, selected) in
                [(1, 7, Some(901)), (1, 8, None), (0, 7, None), (2, 7, None)]
            {
                let mut s = state();
                s.mode = mode;
                s.double = true;
                s.base.has = has;
                s.base.token = token;
                if large {
                    s.fee = Map::Large(BTreeMap::new());
                }
                s.fee.insert(7, 901);
                s.markets = (0..=111).map(|id| market_fixture(id, 1)).collect();
                with(|f| f.primary = 4);
                driver(&mut s, &time(0, 0));
                let expected = if mode == 2 {
                    vec![0, 18, 44, 53, 55, 58, 59, 60, 108, 109]
                } else {
                    (0..=111).collect()
                };
                with(|f| {
                    assert_eq!(f.markets, expected);
                    assert_eq!(f.queried, vec![(1, 14); expected.len() + 1]);
                    assert_eq!(f.seen, [(1, 8 + expected.len() as u64, selected)])
                });
            }
        }
    }
}
#[test]
fn volume_report_and_saturation() {
    let mut s = state();
    s.double = true;
    s.markets.push(market_fixture(3, 1));
    with(|f| f.primary = 1 << 63);
    driver(&mut s, &time(0, 0));
    with(|f| {
        assert_eq!(f.reports.len(), 2);
        assert_eq!(f.reports[0], f.reports[1]);
        assert_eq!(f.seen, [(1, u64::MAX, None)])
    });
}
fn records(s: &str, sep: char) -> impl Iterator<Item = &str> {
    s.split(sep).filter(|&s| s != "-")
}
fn number(s: &str) -> u64 {
    s.parse().unwrap()
}
fn payload(n: u64) -> [u64; 15] {
    std::array::from_fn(|i| n * 100 + i as u64)
}
fn address(n: u64) -> Address {
    Address([n.try_into().unwrap(); 20])
}
fn row(tag: u64, day: u64, id: u64, record: u64) -> Update {
    let tag = match tag {
        0 => Some(Some(false)),
        1 => Some(Some(true)),
        2 => Some(None),
        3 => None,
        _ => panic!("invalid Rust tag"),
    };
    Update {
        tag,
        day: day.try_into().unwrap(),
        rates: payload(record),
        key: address(id),
    }
}
fn balances(s: &str) -> Map<u64, u64> {
    Map::Small(
        records(s, ',')
            .map(|r| {
                let (k, v) = r.split_once(':').unwrap();
                (number(k), number(v))
            })
            .collect(),
    )
}
fn ledger(entries: &str, kind: &str) -> Map<u64, [u64; 6]> {
    let values = records(entries, ',').map(|line| {
        let mut columns = line.split(':').map(number);
        let key = columns.next().unwrap();
        let cell = columns.collect::<Vec<_>>().try_into().unwrap();
        (key, cell)
    });
    match kind {
        "tree" => Map::Large(values.collect()),
        "deque" => Map::Small(values.collect()),
        _ => panic!("map type"),
    }
}
fn seeded(s: &mut State, id: u64, user: User) {
    #[cfg(not(upper))]
    let _ = s.users.get_or_default(0, address(id));
    #[cfg(upper)]
    let _ = s.users.entry(0, address(id)).or_default();
    let b = s
        .users
        .cells
        .iter_mut()
        .find(|b| b.key == address(id))
        .unwrap();
    b.u = user;
}
#[test]
fn interpreted_settlement_cases() {
    let mut counts = [0; 2];
    for line in include_str!("../RE-004-i3913-daily-ledger-settlement/cases.tsv")
        .lines()
        .filter(|l| !l.starts_with('#'))
    {
        let [
            variant,
            name,
            carry,
            updates,
            before,
            users,
            _,
            after,
            expect,
            earlier,
            final_report,
        ]: [&str; 11] = line.split('\t').collect::<Vec<_>>().try_into().unwrap();
        // The source only admits four defined tags. The independent interpreter
        // also tries two malformed values, which would be UB as a Rust enum.
        if records(updates, ',').any(|x| number(x.split(':').next().unwrap()) > 3) {
            continue;
        }
        let large = match variant {
            "0x54c7b10" => false,
            "0x54c6f10" => true,
            _ => panic!("variant"),
        };
        counts[usize::from(large)] += 1;
        let mut s = state();
        s.collected = balances(before);
        for entry in records(users, ';') {
            let [id, kind, day, tokens]: [&str; 4] =
                entry.split('|').collect::<Vec<_>>().try_into().unwrap();
            let id = number(id);
            seeded(
                &mut s,
                id,
                User {
                    rates: Some(payload(1000 + id)),
                    tokens: ledger(tokens, kind),
                    day: day.parse().unwrap(),
                    ..User::default()
                },
            );
        }
        let mut batches = vec![];
        if carry != "0" {
            // The interpreter starts at batch entry. Materialize its prior credit
            // with a separate, earlier user, so the driver still starts from zero.
            let mut prior = User::default();
            prior.tokens.insert(0, [0, 0, 0, 0, 0, number(carry)]);
            seeded(&mut s, 254, prior);
            batches.push((address(1), vec![row(0, 0, 254, 0)]));
        }
        let updates = records(updates, ',')
            .enumerate()
            .map(|(n, rec)| {
                let [tag, day, id]: [u64; 3] = rec
                    .split(':')
                    .map(number)
                    .collect::<Vec<_>>()
                    .try_into()
                    .unwrap();
                row(tag, day, id, n as u64)
            })
            .collect();
        batches.push((address(2), updates));
        with(|f| {
            f.rows = batches;
            f.large = large;
        });
        driver(&mut s, &time(0, 0));
        assert_eq!(s.collected, balances(after), "{name}");
        let users: Vec<_> = s
            .users
            .cells
            .iter()
            .filter(|b| b.key != address(254))
            .collect();
        assert_eq!(users.len(), records(expect, ';').count(), "{name}");
        for check in records(expect, ';') {
            let [id, fee, kind, day, rows]: [&str; 5] =
                check.split('|').collect::<Vec<_>>().try_into().unwrap();
            let user = &users
                .iter()
                .find(|b| b.key == address(number(id)))
                .unwrap()
                .u;
            let index = if let Some(id) = fee.strip_prefix('u') {
                1000 + number(id)
            } else {
                number(fee)
            };
            assert_eq!(user.rates, Some(payload(index)), "{name}");
            assert_eq!(user.day, day.parse::<u32>().unwrap(), "{name}");
            assert_eq!(user.tokens, ledger(rows, kind), "{name}");
            assert!(user.previous.is_empty() && user.trailing.is_none());
        }
        let reports = records(earlier, ',')
            .chain(records(final_report, ','))
            .count();
        with(|f| assert_eq!(f.reports.len(), reports, "{name}"));
    }
    assert_eq!(counts, [28, 28]);
}

#[cfg(upper)]
pub(super) unsafe fn append<'a>(
    t: &'a mut Table,
    c: &'a mut Cells,
    h: u64,
    k: Address,
    v: User,
) -> Taken<'a> {
    let index = c.len();
    let found = t.insert_unique(h, index, |&i| c[i].hash);
    c.push(Bucket {
        key: k,
        hash: h,
        u: v,
    });
    Taken { cells: c, found }
}
