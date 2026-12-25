// SPDX-License-Identifier: MIT
// Driver appended only to the offline fixture executable.
use assets::{Map, MarginMode, PerpAssetInfo};
use node115_overflow_event::overflow_event::{last_site, reset};
use std::collections::VecDeque;
use std::io::{self, BufRead};
use std::mem::{offset_of, size_of};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicU32, Ordering};

static FAILED_LINE: AtomicU32 = AtomicU32::new(0);

fn layout() {
    assert_eq!(size_of::<Position>(), 64);
    assert_eq!(offset_of!(Position, size), 16);
    assert_eq!(offset_of!(Position, extra), 48);
    assert_eq!(offset_of!(Position, table), 56);
    assert_eq!(size_of::<Collection>(), 120);
    assert_eq!(offset_of!(Collection, first), 0);
    assert_eq!(offset_of!(Book, count), 32);
    assert_eq!(offset_of!(State, users), 0x60);
    assert_eq!(offset_of!(State, notify), 0xa8);
    assert_eq!(offset_of!(State, count), 0xf0);
    assert_eq!(offset_of!(State, nonempty), 0x110);
    assert_eq!(offset_of!(State, touched), 0x128);
    assert_eq!(size_of::<Side>(), 0x120);
    assert_eq!(offset_of!(Side, size), 8);
    assert_eq!(offset_of!(Side, account), 0xf8);
    assert_eq!(offset_of!(FillContext, b), 0x120);
    assert_eq!(offset_of!(FillContext, asset), 0x240);
    assert_eq!(offset_of!(FillContext, price), 0x248);
    assert_eq!(offset_of!(FillContext, qty), 0x250);
    assert_eq!(offset_of!(FillContext, added), 0x258);
    assert_eq!(offset_of!(Context<'static>, notify), 24);
}

fn make_side(start: u8, tag: u32, size: i64) -> Side {
    Side {
        tag,
        kind: 0x1212,
        size,
        opaque: [0; 29],
        account: Cell::new(Account(std::array::from_fn(|i| start + i as u8))),
        tail: [0; 20],
    }
}

fn world() -> State {
    let header = PerpMeta {
        universe: (0..2)
            .map(|_| PerpAssetInfo {
                pad00: [0; 24],
                margin_table_id: 0,
                margin_mode: MarginMode::Normal,
                sz_decimals: 0,
                pad1e: [0; 2],
            })
            .collect(),
        pad18: [0; 3],
        margin_tables: Map::Small(Default::default()),
        pdi: 0,
        default_deduction: 0,
    };
    let mut s = State {
        header,
        users: IndexMap::new(),
        notify: Users::new(),
        count: Counts::new(),
        nonempty: BTreeMap::new(),
        touched: BTreeMap::new(),
    };
    s.count.insert(1, SignedSz(97));
    s
}

fn check_row(text: &str, source: &[&str]) {
    let mut columns = text.split_ascii_whitespace();
    macro_rules! take {
        () => {
            columns.next().unwrap().parse().unwrap()
        };
    }
    let fresh: u8 = take!();
    let selector: u32 = take!();
    let tag: u32 = take!();
    let old: i64 = take!();
    let stored: i64 = take!();
    let price: u64 = take!();
    let qty: u64 = take!();
    let added: u64 = take!();
    let previous: u64 = take!();
    let status = columns.next().unwrap();
    let value: u64 = take!();
    let events = columns.next().unwrap();
    assert!(columns.next().is_none());

    let side = |start, selected| {
        if selected {
            make_side(start, tag, old)
        } else {
            make_side(start, 1, 119)
        }
    };
    let fill = FillContext {
        a: side(0x31, selector == 0),
        b: side(0x61, selector != 0),
        asset: 1,
        price,
        qty,
        added,
    };
    let key = if selector == 0 {
        fill.a.account.get()
    } else {
        fill.b.account.get()
    };
    let mut s = world();
    let mut positions = VecDeque::with_capacity(4);
    let book = &mut s.users.entry(key).or_default().first;
    if fresh == 0 {
        let pos = |index| Position {
            leverage: Leverage::Cross(7),
            size: if index == 1 { stored } else { 0 },
            opaque: 13,
            funding: [14, 15],
            extra: if index == 1 { previous } else { 53 },
            table: 33,
        };
        positions.push_front((0, pos(0)));
        positions.push_back((1, pos(1)));
        positions.push_back((2, pos(2)));
        assert_eq!(positions.as_slices().0.len(), 1);
        book.count = u64::from(stored != 0);
    }
    book.positions = L1Map::Small(positions);
    reset();
    FAILED_LINE.store(0, Ordering::Relaxed);
    let result = catch_unwind(AssertUnwindSafe(|| writer(&mut s, selector, &fill)));
    let stop = match status {
        "skip" | "ok" => None,
        "quantity" => Some("i64::try_from(fill.qty)"),
        "product" => Some("value.unwrap()"),
        "previous" => Some("i64::try_from(row.extra)"),
        _ => panic!("unexpected status"),
    };
    assert_eq!(result.is_err(), stop.is_some(), "{text}");
    if let Some(token) = stop {
        let line = FAILED_LINE.load(Ordering::Relaxed);
        assert!(
            source[line as usize - 1].contains(token),
            "{text} panic at {line}"
        );
    }
    let recorded = last_site(Kind::K0).map(|site| site.line);
    let expected = match events {
        "-" => None,
        "size" => Some(
            source
                .iter()
                .position(|l| l.contains("overflow_event(Kind::K0);"))
                .unwrap() as u32
                + 1,
        ),
        "value" | "size,value" => Some(
            source
                .iter()
                .rposition(|l| l.trim() == "overflow_event(Kind::K0);")
                .unwrap() as u32
                + 1,
        ),
        _ => panic!("unexpected event"),
    };
    assert_eq!(recorded, expected, "{text}");
    assert_eq!(s.users.len(), 1);
    assert_eq!(s.touched.len(), usize::from(status != "skip"));
    assert_eq!(s.touched.contains_key(&key), status != "skip");
    assert!(s.nonempty.is_empty() && s.notify.is_empty());
    assert_eq!(s.count.get(&1).unwrap().0, 97);
    let book = &s.users[&key].first;
    assert_eq!(book.count, u64::from(stored != 0));
    assert_eq!(book.positions.len(), if fresh == 0 { 3 } else { 1 });
    let row = book.positions.get(&1).unwrap();
    assert_eq!((row.size, row.extra), (stored, value), "{text}");
    assert_eq!(row.divisor(), if fresh == 0 { 7 } else { 3 });
    if fresh == 0 {
        for k in [0, 1, 2] {
            let pos = book.positions.get(&k).unwrap();
            assert_eq!(
                (pos.size, pos.table, pos.opaque, pos.funding),
                (if k == 1 { stored } else { 0 }, 33, 13, [14, 15])
            );
            if k != 1 {
                assert_eq!(pos.extra, 53);
            }
        }
    } else {
        assert_eq!((row.opaque, row.table, row.funding), (0, 0, [0; 2]));
    }
}

fn main() {
    layout();
    let source = include_str!(concat!(env!("WRITER_DRIVER")))
        .lines()
        .collect::<Vec<_>>();
    std::panic::set_hook(Box::new(|p| {
        if let Some(site) = p.location() {
            FAILED_LINE.store(site.line(), Ordering::Relaxed);
        }
    }));
    let mut count = 0;
    for row in io::stdin().lock().lines() {
        let line = row.unwrap();
        if catch_unwind(AssertUnwindSafe(|| check_row(&line, &source))).is_err() {
            eprintln!(
                "failed fixture at line {}: {}",
                FAILED_LINE.load(Ordering::Relaxed),
                line
            );
            std::process::exit(1);
        }
        count += 1;
    }
    assert_eq!(count, 1582);
    println!("passed {count} position entry fixtures");
}
