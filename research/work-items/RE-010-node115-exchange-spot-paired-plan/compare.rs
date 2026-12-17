//! RE-010. Compare paired operation arguments and preparation failures.
use exchange::{
    action_dispatch::{
        accounts::AccountState,
        aliases::{AliasTable, Overrides},
        outcome::Outcome,
        selection::Admission,
    },
    assets::{
        NoopOverflowSink, Px, RecordingOverflowSink, Side, SpotAsset, SpotPairMeta, SpotTokenMeta,
        Sz, Token,
    },
    orchestrator::Exchange,
    orderbook::{tif_name_codec::Tif, InsertOrderRequest},
    placement::PlacementRequest,
    spot_orders::SpotOrder,
    spot_paired_plan::SpotPairedOperation::*,
    spot_pretrade::SpotPretrade,
    trading::{OrderError, PreparedType},
};
use std::io::{self, BufRead};
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut it = line.split_whitespace().map(|v| v.parse::<u64>().unwrap());
        let [other_decimals, reduce, quote, client, user_zero, restricted, paused] =
            std::array::from_fn(|_| it.next().unwrap());
        let [ask, price, lots, tif, asset, total, hold, decimals, missing, own, first, second] =
            std::array::from_fn(|_| it.next().unwrap());
        let mut ex = Exchange::new();
        let mut accounts = AccountState::default();
        ex.spot_meta.tokens = vec![
            SpotTokenMeta {
                sz_decimals: 0,
                wei_decimals: decimals as u8
            };
            4
        ];
        ex.spot_meta.universe = [1, 3]
            .map(|i| SpotPairMeta {
                base: Token(i),
                quote: Token(quote),
            })
            .into();
        accounts.outcomes.outcomes.insert(
            41,
            Outcome {
                tokens: [1, 3],
                ..Default::default()
            },
        );
        let base = 1 + asset * 2;
        ex.spot_meta.tokens[(4 - base) as usize].wei_decimals = other_decimals as u8;
        for (i, k) in [1, 3].into_iter().enumerate() {
            if missing != 3 || k == base {
                ex.spot_orders
                    .token_outcomes
                    .insert(Token(k), 41 + u64::from(missing == 4 && k != base));
            }
            if missing != 5 || k != base {
                accounts
                    .outcomes
                    .token_spot_pairs
                    .insert(k as usize, vec![i]);
            }
        }
        let user = if user_zero == 0 {
            std::array::from_fn(|i| i as u8)
        } else {
            [0; 20]
        };
        let mut other = user;
        other[19] = 0xfe;
        if missing != 1 {
            let token = if (ask == 1) ^ (missing == 2) {
                base
            } else {
                quote
            };
            let b = accounts
                .rewards
                .spot
                .user_states
                .entry(user)
                .or_default()
                .entry(token as usize)
                .or_default();
            b.total = total;
            b.hold = hold;
        }
        let books = [SpotAsset(asset ^ ask), SpotAsset(asset ^ ask ^ 1)];
        for (j, n) in [first, second].into_iter().enumerate() {
            let book = ex.spot_orders.book_mut(books[j]);
            for i in 0..n {
                let px = it.next().unwrap();
                for z in 0..2 {
                    let key = j as u64 * 8 + 2 * i + z;
                    let order = InsertOrderRequest {
                        oid: 100 - key,
                        user: if own >> key & 1 == 1 { user } else { other },
                        side: if j == 0 { Side::Ask } else { Side::Bid },
                        limit_px: Px(px),
                        sz: Sz(it.next().unwrap()),
                        tif: Tif::Gtc,
                        reduce_only: false,
                        timestamp: 0,
                        cloid: None,
                    };
                    book.append_resting(&order, order.sz, None, &mut NoopOverflowSink)
                        .unwrap();
                }
            }
        }
        assert_eq!(it.next(), None);
        let order = SpotOrder {
            lots,
            order_type: PreparedType::Limit(tif as u8),
            price,
            asset: SpotAsset(asset),
            side: Side::from_raw_byte(ask as u8),
            reduce_only: reduce != 0,
            client_id: (client != 0).then(|| std::array::from_fn(|i| 16 + i as u8)),
        };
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
        let mut sink = RecordingOverflowSink::default();
        let request = PlacementRequest {
            index: 0,
            user,
            order: &order,
            builder: None,
            bid: 0,
        };
        let SpotPretrade::Paired {
            order,
            books: indices,
        } = ex
            .dispatch_spot_book::<()>(
                &request,
                &mut gate,
                false,
                |_, _, _, _| unreachable!(),
                |_, _, _| unreachable!(),
                |_, _, _| unreachable!(),
            )
            .unwrap()
        else {
            unreachable!()
        };
        assert_eq!(books, indices);
        let mut diag = String::new();
        match ex.plan_spot_pair(
            &order,
            indices,
            user,
            &mut gate,
            &mut sink,
            |out, a, code| {
                assert!(out.flagged);
                diag = format!(
                    " {code} {} {}",
                    a.accounts.outcomes.paused as u8,
                    a.is_restricted(&user) as u8
                );
            },
        ) {
            Ok(plan) => {
                print!(
                    "{}",
                    match plan.operation {
                        Inverse { .. } => 1,
                        Direct => 2,
                        PostOnlyCross => 3,
                    }
                );
                emit(&plan.primary, true);
                print!(" {} {}", plan.outcome_id, plan.cancel.len());
                for (asset, oid) in plan.cancel {
                    print!(" {} {oid}", asset.0)
                }
                if let Inverse {
                    order,
                    amounts,
                    quote,
                } = plan.operation
                {
                    emit(&order, false);
                    print!(" {}", amounts.len());
                    for (k, v) in amounts {
                        print!(" {} {}", k.0, v.0)
                    }
                    print!(
                        " {} {} {}",
                        quote.0 .0,
                        quote.1 .0,
                        plan.primary.side.as_u8()
                    );
                }
            }
            Err(OrderError::Status(0x155)) => print!("341"),
            Err(e) => panic!("{e:?}"),
        }
        assert_eq!(gate.accounts.outcomes.paused, ex.outcome.flagged);
        assert_eq!(
            gate.is_restricted(&user),
            ex.outcome.affected.contains(&user)
        );
        println!(
            " {} {} {}{diag}",
            sink.events.len(),
            gate.accounts.outcomes.paused as u8,
            gate.is_restricted(&user) as u8
        );
    }
}
fn emit(order: &SpotOrder, primary: bool) {
    let bytes = order.prepared_row();
    if primary {
        print!(" {}", bytes[0]);
    }
    print!(
        " {} {} {} {} {} {} {} ",
        order.lots, bytes[16], bytes[25], order.price, order.asset.0, bytes[48], bytes[49]
    );
    if let Some(id) = order.client_id {
        for b in id {
            print!("{b:02x}")
        }
    } else {
        print!("-")
    }
}
