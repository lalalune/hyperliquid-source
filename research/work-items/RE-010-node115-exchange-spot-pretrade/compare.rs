//! RE-010. Single spot book replies and paired entry on node #115.
use exchange::{
    action_dispatch::{
        accounts::AccountState,
        aliases::{AliasTable, Overrides},
        outcome::Outcome,
        selection::Admission,
    },
    assets::{Side, SpotAsset, SpotPairMeta, SpotTokenMeta, Token},
    orchestrator::Exchange,
    placement::{Placement, PlacementRequest},
    spot_orders::SpotOrder,
    spot_pretrade::SpotPretrade,
    trading::{OrderError, PreparedType},
};
use std::{
    cell::RefCell,
    io::{self, BufRead},
};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut input = line.split_whitespace().map(|s| s.parse::<u64>().unwrap());
        let [mode, asset, price, lots, ask, tif, client, flag, reason, user_zero, restricted, paused, oid, priority] =
            std::array::from_fn(|_| input.next().unwrap());
        assert_eq!(input.next(), None);
        let user = if user_zero != 0 {
            [0; 20]
        } else {
            std::array::from_fn(|i| i as u8)
        };
        let mut ex = Exchange::new();
        let mut accounts = AccountState::default();
        ex.spot_meta.tokens = vec![
            SpotTokenMeta {
                sz_decimals: 0,
                wei_decimals: 8
            };
            4
        ];
        ex.spot_meta.universe = [1, 3]
            .map(|i| SpotPairMeta {
                base: Token(i),
                quote: Token(0),
            })
            .into();
        let (base, other) = if asset == 0 { (1, 3) } else { (3, 1) };
        let base_token = Token(base as u64);
        if matches!(mode, 1 | 8) {
            ex.spot_orders.classified.insert(base_token);
        }
        if mode >= 2 {
            ex.spot_orders.token_outcomes.insert(base_token, 41);
            if mode != 2 {
                accounts.outcomes.outcomes.insert(
                    if mode == 3 { 42 } else { 41 },
                    Outcome {
                        tokens: match mode {
                            6 => [base, base],
                            9 => [other, base],
                            _ => [base, other],
                        },
                        ..Default::default()
                    },
                );
            }
            let inv = (1 - asset) as usize;
            accounts.outcomes.token_spot_pairs.insert(
                other,
                match mode {
                    4 => vec![],
                    5 => vec![inv, asset as usize],
                    _ => vec![inv],
                },
            );
        }
        let initial: std::collections::BTreeSet<_> = if restricted == 1 {
            [user].into()
        } else {
            Default::default()
        };
        ex.outcome.affected = initial.clone();
        ex.outcome.flagged = paused != 0;
        accounts.outcomes.paused = paused != 0;
        let mut gate = Admission {
            overrides: Overrides::Tree(&Default::default()),
            aliases: AliasTable {
                rows: &[],
                controls: &[],
                buckets: &[],
                seeds: [0; 2],
            },
            restricted: &initial,
            selector: &Default::default(),
            state: &mut Default::default(),
            accounts: &mut accounts,
        };
        let order = SpotOrder {
            asset: SpotAsset(asset),
            price,
            lots,
            side: Side::from_raw_byte(ask as u8),
            order_type: PreparedType::Limit(tif as u8),
            reduce_only: false,
            client_id: (client != 0).then(|| std::array::from_fn(|i| 16 + i as u8)),
        };
        let request = PlacementRequest {
            index: 0,
            user,
            order: &order,
            builder: None,
            bid: 0,
        };
        let trace = RefCell::new(String::from("-"));
        let mut diag = String::new();
        let result = ex.dispatch_spot_book(
            &request,
            &mut gate,
            flag != 0,
            |_, _, row, pending: &mut Vec<()>| {
                assert_eq!((row.user, row.order), (user, &order));
                assert!(pending.is_empty());
                trace.borrow_mut().push('m');
                if reason != 0 {
                    return Err([reason, 0x237, 0x8345, 0x4620]);
                }
                Ok(Placement {
                    oid,
                    client_id: order.client_id,
                    fills: vec![],
                    check_resting_priority: priority != 0,
                })
            },
            |_, _, pending| {
                assert!(pending.is_empty());
                trace.borrow_mut().push('e');
            },
            |outcome, gate, code| {
                assert_eq!(outcome.flagged, gate.accounts.outcomes.paused);
                assert_eq!(outcome.affected.contains(&user), gate.is_restricted(&user));
                diag = format!(
                    " {code} {} {}",
                    u8::from(outcome.flagged),
                    u8::from(gate.is_restricted(&user))
                );
            },
        );
        assert_eq!(ex.outcome.flagged, gate.accounts.outcomes.paused);
        assert_eq!(
            ex.outcome.affected.contains(&user),
            gate.is_restricted(&user)
        );
        let words = match result {
            Ok(SpotPretrade::Executed(row)) => {
                let client = row.client_id.map_or_else(
                    || "-".to_owned(),
                    |v| v.iter().map(|b| format!("{b:02x}")).collect(),
                );
                format!(
                    "{price} 418 {} {client} {}",
                    row.oid,
                    u8::from(row.check_resting_priority)
                )
            }
            Ok(SpotPretrade::Paired {
                order: paired,
                books,
            }) => {
                trace.borrow_mut().push('p');
                assert_eq!(
                    paired,
                    SpotOrder {
                        price: paired.price,
                        ..order
                    }
                );
                format!("{} 0 {} {}", paired.price, books[0].0, books[1].0)
            }
            Err(
                e @ OrderError::SpotMarket {
                    external,
                    words: [a, b, c, d],
                    ..
                },
            ) => format!("{price} {} {external} {a} {b} {c} {d}", e.status().unwrap()),
            Err(e) => format!("- {}", e.status().unwrap()),
        };
        println!(
            "{} {words} {} {}{diag}",
            trace.into_inner(),
            u8::from(ex.outcome.flagged),
            u8::from(gate.is_restricted(&user))
        );
    }
}
