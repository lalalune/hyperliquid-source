// SPDX-License-Identifier: MIT
use assets::{MarginMode, PerpAssetInfo, PerpMeta};
use std::cell::Cell;
use std::collections::{BTreeMap, VecDeque};
use std::panic::{catch_unwind, AssertUnwindSafe};

thread_local! {
    static SUMMARY: Cell<(i64, u64, i64)> = const { Cell::new((0, 0, 0)) };
    static ALERTS: Cell<usize> = const { Cell::new(0) };
}
fn alert(k: u8) {
    assert_eq!(k, 0);
    ALERTS.set(ALERTS.get() + 1);
}
fn cross(a: &Account, all: bool, req: u8, _: MaybeUninit<u8>, o: &[u64; 3], s: &State) -> Summary {
    assert!(!all && req == 1 && std::ptr::eq(o, &s.oracle));
    let (value, margin, balance) = SUMMARY.get();
    assert_eq!(a.extra as i64, balance);
    Summary {
        value,
        margin,
        rest: [0; 2],
    }
}

fn main() {
    use std::io::BufRead;
    let keys = [Key([1; 20]), Key([2; 20])];
    std::panic::set_hook(Box::new(|_| {}));
    for line in std::io::stdin().lock().lines() {
        let line = line.unwrap();
        let [store, side_id, mode, d, acc, size, balance, value, margin, qty, px, mark]: [i64; 12] =
            line.split_whitespace()
                .map(|v| v.parse().unwrap())
                .collect::<Vec<_>>()
                .try_into()
                .unwrap();
        let asset = 10_000u64;
        let mut state = State {
            meta: PerpMeta {
                pdi: 1,
                default_deduction: 0,
                margin_tables: Map::default(),
                pad18: [0; 3],
                universe: vec![PerpAssetInfo {
                    pad00: [0; 24],
                    margin_table_id: d as u32,
                    sz_decimals: 0,
                    pad1e: [0; 2],
                    margin_mode: match mode {
                        0 => MarginMode::Normal,
                        1 => MarginMode::NoCross,
                        _ => MarginMode::StrictIsolated,
                    },
                }],
            },
            accounts: IndexMap::new(),
            middle: [0; 20],
            oracle: [0; 3],
        };
        let select = usize::from(side_id != 0);
        if store != 0 {
            let mut account = Account {
                extra: balance as u64,
                ..Account::default()
            };
            if store >= 2 {
                state.meta.universe.clear(); // An accidental miss will panic.
                let lev = u32::try_from(d).unwrap().try_into().unwrap();
                let leverage = if mode == 0 {
                    Leverage::Cross(lev)
                } else {
                    Leverage::Isolated {
                        leverage: lev,
                        raw_usd: acc,
                    }
                };
                let row = Position {
                    leverage,
                    size,
                    fields: [7, 8, 9, 10],
                    table: 50,
                };
                let mut list = VecDeque::with_capacity(64);
                for k in 0..112usize {
                    if k >= 64 {
                        list.pop_front();
                    }
                    list.push_back((
                        k + 9940,
                        if k == 60 {
                            row
                        } else {
                            Position::empty(Leverage::Cross(lev))
                        },
                    ));
                }
                assert!(!list.as_slices().1.is_empty());
                account.first.map = if store == 2 {
                    Map::Small(list)
                } else {
                    Map::Large(BTreeMap::from_iter(list))
                };
            }
            state.accounts.insert(keys[select], account);
            if store >= 2 {
                state.accounts.insert(keys[1 - select], Account::default());
            }
        }
        let mark = Cell::new(mark);
        let check = Check {
            keys: &keys,
            state: &state,
            asset: &asset,
            qty: &(qty as u64),
            price: &(px as u64),
            mark: &mark,
            unused: &0,
        };
        SUMMARY.set((value, margin as u64, balance));
        ALERTS.set(0);
        let result = catch_unwind(AssertUnwindSafe(|| unsafe { side(&check, side_id as u32) }));
        let label = match result {
            Ok(Some(true)) => 1,
            Ok(Some(false)) => 0,
            Ok(None) => 2,
            Err(_) => 3,
        };
        println!("{} {}", label, ALERTS.get());
    }
}
