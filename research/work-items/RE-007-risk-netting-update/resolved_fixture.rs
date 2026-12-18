use assets::{Map, MarginMode, MarginTable64, MarginTier, PerpAssetInfo};
use std::collections::{BTreeMap, VecDeque};
use std::panic::{AssertUnwindSafe, catch_unwind};

fn make_state(id: u32, mode: MarginMode) -> PerpMeta {
    PerpMeta {
        universe: vec![PerpAssetInfo {
            pad00: [0; 24],
            margin_table_id: id,
            margin_mode: mode,
            sz_decimals: 0,
            pad1e: [0; 2],
        }],
        pad18: [0; 3],
        margin_tables: Map::Small(VecDeque::new()),
        pdi: 0,
        default_deduction: 42,
    }
}

fn tier(lev: u8) -> MarginTier {
    // Other bytes in the loaded word are deliberately nonzero.
    MarginTier {
        pad00: [0; 24],
        max_leverage: lev.try_into().unwrap(),
        pad19: [0xff; 3],
        pad1c: 5,
    }
}
fn table(tree: bool, lev: Option<u8>) -> MarginTable64 {
    let mut rows = VecDeque::new();
    if let Some(lev) = lev {
        rows.push_back((7, tier(lev)));
        rows.push_back((100, tier(1)));
    }
    let tiers = if tree {
        Map::Large(BTreeMap::from_iter(rows))
    } else {
        Map::Small(rows)
    };
    MarginTable64 {
        description: "custom".into(),
        tiers,
        maintenance_deduction: 99,
    }
}

fn insert(state: &PerpMeta, expected: Option<u32>) {
    let mut book = Book {
        positions: L1Map::new(),
        count: 0,
        tail: [0; 4],
    };
    let mut cash = 500;
    let mut ctx = Context {
        key: [0; 20],
        notify: None,
    };
    let args = Args {
        price: &100,
        delta: &2,
        floor: &0,
        cap: &100,
    };
    let result = catch_unwind(AssertUnwindSafe(|| {
        store(&mut book, 0, state, None, &mut ctx, &mut cash, &args)
    }));
    let Some(d) = expected else {
        assert!(result.is_err());
        assert_eq!((book.positions.len(), book.count, cash), (0, 0, 500));
        return;
    };
    result.unwrap();
    let row = book.positions.get(&0).unwrap();
    assert_eq!(
        (book.count, row.size, row.table, row.divisor().get()),
        (1, 2, state.universe[0].margin_table_id, d)
    );
    match (state.universe[0].margin_mode, row.leverage) {
        (MarginMode::Normal, Leverage::Cross(_)) => assert_eq!(cash, 300),
        (MarginMode::NoCross | MarginMode::StrictIsolated, Leverage::Isolated { raw_usd, .. }) => {
            let fee = 200 / i64::from(d);
            assert_eq!((cash, raw_usd), (500 - fee, fee - 200));
        }
        _ => panic!("mode"),
    }
}

fn main() {
    use std::mem::{offset_of, size_of};
    assert_eq!(size_of::<MarginTable64>(), 64);
    assert_eq!(offset_of!(MarginTable64, tiers), 24);
    assert_eq!(offset_of!(PerpMeta, margin_tables), 48);
    assert_eq!(offset_of!(PerpMeta, default_deduction), 88);
    std::panic::set_hook(Box::new(|_| {}));
    let mut checks = 0;
    for mode in [
        MarginMode::Normal,
        MarginMode::NoCross,
        MarginMode::StrictIsolated,
    ] {
        for id in 0..50 {
            let state = make_state(id, mode);
            let d = if id == 0 { 3 } else { id.min(20) };
            insert(&state, Some(d));
            checks += 1;
        }
        for id in [50, u32::MAX] {
            insert(&make_state(id, mode), None);
            checks += 1;
            for outer in [false, true] {
                for inner in [false, true] {
                    for lev in 0..=255u8 {
                        let mut state = make_state(id, mode);
                        let table = table(inner, (lev != 0).then_some(lev));
                        state.margin_tables = if outer {
                            Map::Large(BTreeMap::from([(id, table)]))
                        } else {
                            Map::Small(VecDeque::from([(id, table)]))
                        };
                        let view = margin_table_tier_lookup(&state, id);
                        assert_eq!(
                            (view.description, view.maintenance_deduction),
                            ("custom", 99)
                        );
                        insert(
                            &state,
                            Some(if lev == 0 { 3 } else { u32::from(lev.min(20)) }),
                        );
                        checks += 1;
                    }
                }
            }
        }
    }
    assert_eq!(checks, 6300);
    println!("6300 writebacks: 150 built-in, 6144 custom, 6 missing custom");
}
