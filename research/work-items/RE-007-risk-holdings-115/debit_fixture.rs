use assets::{Map, MarginMode, PerpAssetInfo};
use notify::{Address, Agg, Pos, qtys::Ntl};
use std::mem::{offset_of, size_of};
use std::panic::{AssertUnwindSafe, catch_unwind};

fn state(mode: MarginMode) -> PerpMeta {
    PerpMeta {
        universe: vec![PerpAssetInfo {
            pad00: [0; 24],
            margin_table_id: 3,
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

fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    assert_eq!(size_of::<Leverage>(), 16);
    assert_eq!(offset_of!(Leverage, mode), 0);
    assert_eq!(offset_of!(Leverage, divisor), 4);
    assert_eq!(offset_of!(Leverage, raw_usd), 8);
    assert_eq!(size_of::<Position>(), 64);
    assert_eq!(offset_of!(Book, count), 32);
    let iso = state(MarginMode::StrictIsolated);
    interpreted(&iso);
    let cross = state(MarginMode::Normal);
    let mut absent = state(MarginMode::NoCross);
    absent.universe.clear();
    let mut cases = 0;
    for n in [0, 63, 64, 65] {
        let make_book = || {
            let mut b = Book {
                positions: L1Map::new(),
                count: n as u64,
                tail: [9; 4],
            };
            for key in 1..=n {
                let mut p = initial(0, &iso);
                p.size = -1;
                b.positions.insert(key, p);
            }
            b
        };
        let mut book = make_book();
        let mut totals = L1Map::new();
        let key = Address([9; 20]);
        let pos = Pos {
            px: 1.try_into().unwrap(),
            lo: 12,
            hi: 30,
            cap: [0; 2],
            szi: -1,
            lev: 2.try_into().unwrap(),
        };
        let mut users = Users::from([(
            key,
            Agg {
                positions: IndexMap::from([(0, pos)]),
                total: Ntl(15),
            },
        )]);
        let call =
            |b: &mut Book, m: &PerpMeta, t: &mut L1Map<usize, SignedSz>, u: &mut Users, d: i64| {
                let mut ctx = Context {
                    key: key.0,
                    notify: Some(u),
                };
                catch_unwind(AssertUnwindSafe(|| store(b, 0, m, Some(t), &mut ctx, &d))).is_ok()
            };
        // Lookup failure before insertion. A cross default is inserted before
        // the debit-specific check, and stays visible to a later hit.
        assert!(!call(&mut book, &absent, &mut totals, &mut users, 1));
        assert!(book.positions.get(&0).is_none());
        assert!(!call(&mut book, &cross, &mut totals, &mut users, 1));
        assert_eq!(book.positions.get(&0).unwrap().leverage.mode, 0);
        assert!(!call(&mut book, &iso, &mut totals, &mut users, 1));
        assert!(totals.is_empty());
        assert_eq!(users[&key].total.0, 15);
        assert_eq!(book.count, n as u64);
        // A full-width rejection discriminates a dword test from testing bit zero.
        book.positions.get_mut(&0).unwrap().leverage.mode = 0x101;
        assert!(!call(&mut book, &absent, &mut totals, &mut users, 1));
        assert_eq!(book.positions.get(&0).unwrap().leverage.raw_usd, 0);
        book = make_book();
        assert!(call(&mut book, &iso, &mut totals, &mut users, 7));
        assert_eq!(book.positions.is_large(), n >= 64);
        let row = book.positions.get(&0).unwrap();
        assert_eq!(
            (
                row.leverage.mode,
                row.divisor(),
                row.leverage.raw_usd,
                row.size,
                row.table
            ),
            (1, 3, -7, 0, 3)
        );
        assert_eq!(totals.get(&0).unwrap().0, 0);
        assert_eq!(users[&key].total.0, 10);
        assert_eq!(
            (
                users[&key].positions[&0].lev.get(),
                users[&key].positions[&0].szi
            ),
            (3, -1)
        );

        let row = book.positions.get_mut(&0).unwrap();
        row.size = -4;
        row.funding = [32, 50];
        row.extra = 2;
        totals.insert(0, SignedSz(4));
        for x in [i64::MIN, -70, -1, 0, 1, 70, i64::MAX] {
            for y in [i64::MIN, -77, -1, 0, 1, 77, i64::MAX] {
                book.positions.get_mut(&0).unwrap().leverage.raw_usd = x;
                assert!(call(&mut book, &absent, &mut totals, &mut users, y));
                let v = book.positions.get(&0).unwrap();
                let expected = (i128::from(x) - i128::from(y))
                    .clamp(i128::from(i64::MIN), i128::from(i64::MAX));
                assert_eq!(i128::from(v.leverage.raw_usd), expected);
                assert_eq!((v.size, v.funding, v.extra, v.table), (-4, [32, 50], 2, 3));
                assert_eq!(book.tail, [9; 4]);
                assert_eq!(book.count, n as u64);
                assert_eq!(totals.get(&0).unwrap().0, 4);
                assert_eq!(users[&key].total.0, 10);
                cases += 1;
            }
        }
        let v = book.positions.get_mut(&0).unwrap();
        v.size = i64::MIN;
        v.leverage.raw_usd = 8;
        assert!(!call(&mut book, &absent, &mut totals, &mut users, 5));
        assert_eq!(book.positions.get(&0).unwrap().leverage.raw_usd, 3);
        let mut ctx = Context {
            key: key.0,
            notify: None,
        };
        store(&mut book, 0, &absent, None, &mut ctx, &-1);
        assert_eq!(book.positions.get(&0).unwrap().leverage.raw_usd, 4);
    }
    println!(
        "debit {cases} signed pairs, sizes 0/63/64/65, invalid asset, cross insertion, tag 257, post-commit panic"
    );
}

// Compare the interpreted scenarios independently of the collection-size sweep.
fn interpreted(iso: &PerpMeta) {
    use node115_overflow_event::overflow_event::{Kind, last_site, reset};
    use std::io::{self, BufRead};
    let mut runs = 0;
    for input in io::stdin().lock().lines() {
        let input = input.unwrap();
        let mut fields = input.split_whitespace();
        let mut take = || fields.next().unwrap();
        let balance: i64 = take().parse().unwrap();
        let amount: i64 = take().parse().unwrap();
        let size: i64 = take().parse().unwrap();
        let present = take() == "1";
        let status = take();
        let expected: i64 = take().parse().unwrap();
        let saturated = take() == "1";
        assert!(fields.next().is_none());

        let mut positions = std::collections::VecDeque::with_capacity(4);
        let row = |key| {
            let mut p = initial(0, iso);
            p.leverage.divisor = 7;
            p.leverage.raw_usd = balance;
            p.size = if key == 1 { size } else { 0 };
            p.opaque = 32;
            p.funding = [50, 11];
            p.extra = 2;
            (key, p)
        };
        positions.push_front(row(0));
        positions.push_back(row(1));
        positions.push_back(row(2));
        let mut book = Book {
            positions: L1Map::Small(positions),
            count: u64::from(size != 0),
            tail: [11; 4],
        };
        let mut totals = L1Map::new();
        totals.insert(1, SignedSz(97));
        let mut empty = Users::new();
        let mut ctx = Context {
            key: std::array::from_fn(|i| (i + 1) as u8),
            notify: Some(&mut empty),
        };
        reset();
        let result = catch_unwind(AssertUnwindSafe(|| {
            store(
                &mut book,
                1,
                iso,
                present.then_some(&mut totals),
                &mut ctx,
                &amount,
            );
        }));
        assert_eq!(
            if result.is_ok() { "ok" } else { "size" },
            status,
            "{input}"
        );
        assert_eq!(last_site(Kind::K0).is_some(), saturated, "{input}");
        assert_eq!(book.count, u64::from(size != 0));
        assert_eq!(totals.get(&1).unwrap().0, 97);
        assert_eq!(book.tail, [11; 4]);
        assert!(empty.is_empty());
        for key in 0..3 {
            let p = book.positions.get(&key).unwrap();
            assert_eq!(
                p.leverage.raw_usd,
                if key == 1 { expected } else { balance },
                "{input}"
            );
            assert_eq!(p.size, if key == 1 { size } else { 0 });
            assert_eq!(
                (p.opaque, p.funding, p.extra, p.table),
                (32, [50, 11], 2, 3)
            );
        }
        runs += 1;
    }
    assert_eq!(runs, 196);
    println!("passed {runs} interpreted isolated debit cases");
}
