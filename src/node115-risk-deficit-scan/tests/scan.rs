// Exercise the existing binary module without invoking its compile-only entry point.
#[allow(dead_code)]
#[path = "../main.rs"]
mod recon;

use recon::scan::{deficits_all, Params};
use indexmap::IndexMap;
use state::am::{L1Map, Oracle, UserState};
use state::margin_resolver::{CustomTables, Store};
use state::margin_user_state::MarginRequirement;
use state::Account;

#[test]
fn scan_keeps_only_negative_balances_across_row_growth_and_splits() {
    let store = Store {
        prefix: [0; 6],
        custom: CustomTables::Flat(Default::default()),
        unknown: 0,
        default_metadata: 0,
    };
    let oracle = Oracle { rows: vec![] };
    let params = Params {
        req: MarginRequirement::Initial,
        cap: 1.try_into().unwrap(),
    };
    let mut states = IndexMap::new();
    for workers in [1, 2] {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(workers)
            .build()
            .unwrap();
        states.clear();
        for count in 0..=33u8 {
            let rows = pool.install(|| deficits_all(&states, &params, &oracle, &store));
            let expected: Vec<_> = (0..count).filter(|i| i % 3 == 0).collect();
            assert_eq!(rows.len(), expected.len());
            for ((key, deficits), id) in rows.iter().zip(expected) {
                assert_eq!(*key, [255 - id; 20]);
                assert_eq!(deficits.len(), 1);
                assert_eq!(deficits[0].user, *key);
                assert_eq!(deficits[0].asset, None);
                assert_eq!(deficits[0].value, -1);
            }
            states.insert(
                [255 - count; 20],
                Account {
                    state: UserState {
                        positions: L1Map::Small(Default::default()),
                        other: [0; 5],
                        balance: i64::from(count % 3) - 1,
                    },
                    rest: [0; 5],
                },
            );
        }
    }
}
