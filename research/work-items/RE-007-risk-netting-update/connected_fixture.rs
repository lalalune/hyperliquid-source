// Executable made solely from the reconstruction. Panics are caught locally.
use assets::{Map, MarginMode, PerpAssetInfo};
use notify::{Address, Agg, Pos, qtys::Ntl};
use std::io::{self, BufRead};
use std::panic::{AssertUnwindSafe, catch_unwind};

fn state() -> PerpMeta {
    PerpMeta {
        universe: vec![PerpAssetInfo {
            pad00: [0; 24],
            margin_table_id: 12,
            margin_mode: MarginMode::Normal,
            sz_decimals: 0,
            pad1e: [0; 2],
        }],
        pad18: [0; 3],
        margin_tables: Map::Small(Default::default()),
        pdi: 0,
        default_deduction: 0,
    }
}

fn empty() -> Book {
    Book {
        positions: L1Map::new(),
        count: 0,
        tail: [0; 4],
    }
}

fn notify_order() {
    let state = state();
    let key = Address([9; 20]);
    for n in [0, 63, 64, 65] {
        for retry in [false, true] {
            let mut book = empty();
            for k in 1..=n {
                book.positions.insert(k, initial(0, &state));
            }
            let mut cash = 99;
            let mut totals = L1Map::new();
            let pos = Pos {
                px: 1.try_into().unwrap(),
                lo: 12,
                hi: 30,
                cap: [0; 2],
                szi: 1,
                lev: 2.try_into().unwrap(),
            };
            let mut users = Users::from([(
                key,
                Agg {
                    positions: IndexMap::from([(0, pos)]),
                    total: Ntl(u64::MAX),
                },
            )]);
            let run = |b: &mut Book,
                       users: &mut Users,
                       cash: &mut i64,
                       totals: &mut L1Map<usize, SignedSz>,
                       price: u64| {
                let mut ctx = Context {
                    key: key.0,
                    notify: Some(users),
                };
                let args = Args {
                    price: &price,
                    delta: &-2,
                    floor: &0,
                    cap: &3,
                };
                catch_unwind(AssertUnwindSafe(|| {
                    store(b, 0, &state, Some(totals), &mut ctx, cash, &args)
                }))
                .is_ok()
            };
            if retry {
                assert!(!run(
                    &mut book,
                    &mut users,
                    &mut cash,
                    &mut totals,
                    u64::MAX
                ));
                assert_eq!(
                    (
                        book.positions.get(&0).unwrap().size,
                        cash,
                        book.count,
                        totals.len()
                    ),
                    (0, 99, 0, 0)
                );
                assert_eq!(
                    (users[&key].total.0, users[&key].positions[&0].szi),
                    (u64::MAX, 1)
                );
            }
            assert!(run(&mut book, &mut users, &mut cash, &mut totals, 3));
            assert_eq!(book.positions.is_large(), n >= 64);
            assert_eq!(
                (
                    book.positions.get(&0).unwrap().size,
                    cash,
                    book.count,
                    totals.get(&0).unwrap().0
                ),
                (-2, 105, 1, 2)
            );
            let p = &users[&key].positions[&0];
            assert_eq!((p.szi, p.lev.get()), (-2, if retry { 2 } else { 3 }));
            assert_eq!(users[&key].total.0, u64::MAX - if retry { 6 } else { 11 });
        }
    }
}

fn main() {
    use std::mem::{offset_of, size_of};
    assert_eq!(
        (size_of::<Position>(), size_of::<Option<(Position, i64)>>()),
        (64, 72)
    );
    assert_eq!(
        (offset_of!(Position, size), offset_of!(Position, table)),
        (16, 56)
    );
    assert_eq!(
        (
            size_of::<assets::MarginTier>(),
            offset_of!(assets::MarginTier, max_leverage)
        ),
        (32, 24)
    );
    std::panic::set_hook(Box::new(|_| {}));
    notify_order();
    let state = state();
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut parts = line.split_whitespace();
        macro_rules! read {
            () => {
                parts.next().unwrap().parse().unwrap()
            };
        }
        let mode: u32 = read!();
        let d: NonZeroU32 = read!();
        let raw_usd = read!();
        let leverage = match mode {
            0 => Leverage::Cross(d),
            1 => Leverage::Isolated {
                leverage: d,
                raw_usd,
            },
            _ => unreachable!(),
        };
        let row = Position {
            leverage,
            size: read!(),
            opaque: read!(),
            funding: [read!(), read!()],
            extra: read!(),
            table: read!(),
        };
        let price: i64 = read!();
        let delta = read!();
        let mut cash = read!();
        let floor = read!();
        let cap = read!();
        assert!(parts.next().is_none());
        let mut book = empty();
        book.count = u64::from(row.size != 0);
        book.positions.insert(0, row);
        let mut ctx = Context {
            key: [0; 20],
            notify: None,
        };
        let args = Args {
            price: &(price as u64),
            delta: &delta,
            floor: &floor,
            cap: &cap,
        };
        let result = catch_unwind(AssertUnwindSafe(|| {
            store(&mut book, 0, &state, None, &mut ctx, &mut cash, &args)
        }));
        let status = match result {
            Ok(()) => "ok",
            Err(err) => {
                let msg = err
                    .downcast_ref::<String>()
                    .map(String::as_str)
                    .or_else(|| err.downcast_ref::<&str>().copied())
                    .unwrap();
                if msg.contains("TryFromIntError") {
                    "panic"
                } else {
                    assert!(msg.contains("None"));
                    "err"
                }
            }
        };
        let p = book.positions.get(&0).unwrap();
        let acc = match p.leverage {
            Leverage::Cross(_) => {
                assert_eq!(mode, 0);
                0
            }
            Leverage::Isolated { raw_usd, .. } => {
                assert_eq!(mode, 1);
                raw_usd
            }
        };
        println!(
            "{status} {cash} {} {} {acc} {} {} {} {} {} {}",
            book.count,
            p.divisor(),
            p.size,
            p.opaque,
            p.funding[0],
            p.funding[1],
            p.extra,
            p.table
        );
    }
}
