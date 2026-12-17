//! RE-010. Multiple dispatcher-checked spot rows through the ordinary collector.
use exchange::{
    action_dispatch::{
        account_preparation::{borrow_lend::Plan, Ledgers},
        accounts::AccountState,
        aliases::{AliasTable, Overrides},
        checks::Market,
        order_batch::Batch,
        selection::{Admission, HandlerContext},
    },
    action_wire::user::orders::Grouping,
    assets::{
        NoopOverflowSink, OverflowKind, OverflowSink, Px, Side, SpotAsset, SpotPairMeta,
        SpotTokenMeta, Sz, Token,
    },
    builder_fees::OrderAccounts,
    clock::ExchangeTime,
    orchestrator::Exchange,
    orderbook::{tif_name_codec::Tif, InsertOrderRequest},
    placement_gate::PlacementCounters,
    spot_adjusted::{SpotHealth, SpotRatio, SpotSettlement},
    spot_batch::SpotBatchContext,
    spot_book_replies::SpotBookReason,
    spot_borrow::{BorrowHealth, BorrowTerms, SpotBorrowRisk},
    spot_fill_events::SpotExecutionEvent::Book,
    spot_placement_events::SpotBookEvent::Status,
    trading::{OrderContext, OrderError},
    Address,
};
use std::io::{self, BufRead};

struct Disabled;
impl OverflowSink for Disabled {
    fn report(&mut self, _: OverflowKind) {
        unreachable!()
    }
}
impl SpotBorrowRisk for Disabled {
    fn health(&mut self, _: Address) -> Result<BorrowHealth, u8> {
        unreachable!()
    }
    fn amount(&mut self, _: Address, _: Token) -> Result<u64, u8> {
        unreachable!()
    }
    fn terms(
        &mut self,
        _: Address,
        _: SpotAsset,
        _: Token,
        _: Token,
    ) -> Result<Option<BorrowTerms>, u8> {
        unreachable!()
    }
}
impl SpotSettlement<Ledgers<'_>> for Disabled {
    type Update = ();
    fn health(&mut self, _: &AccountState, _: &Ledgers<'_>, _: Address) -> Result<SpotHealth, u8> {
        unreachable!()
    }
    fn ratio(&mut self, _: &AccountState, _: &Ledgers<'_>, _: Address) -> Result<SpotRatio, u8> {
        unreachable!()
    }
    fn withdraw(
        &mut self,
        _: &AccountState,
        _: &Ledgers<'_>,
        _: Address,
        _: Token,
        _: u64,
    ) -> Result<Option<Plan<()>>, u8> {
        unreachable!()
    }
    fn apply(
        &mut self,
        _: &mut AccountState,
        _: &mut Ledgers<'_>,
        _: Address,
        _: Token,
        _: Plan<()>,
    ) {
        unreachable!()
    }
    fn ratio_decreased(&mut self, _: &AccountState, _: Address) {
        unreachable!()
    }
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|v| format!("{v:02x}")).collect()
}

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut input = line.split_whitespace().map(|s| s.parse::<u64>().unwrap());
        let [tag, side, total, held, count, counter, attempts, successes, depth, halted, n] =
            std::array::from_fn(|_| input.next().unwrap());
        let user = [tag as u8; 20];
        let mut ex = Exchange::new();
        ex.next_order_id = counter;
        ex.placement_counters = PlacementCounters {
            attempts,
            successes,
        };
        ex.spot_meta.tokens = vec![
            SpotTokenMeta {
                sz_decimals: 8,
                wei_decimals: 8,
            },
            SpotTokenMeta {
                sz_decimals: 2,
                wei_decimals: 8,
            },
        ];
        ex.spot_meta.universe = vec![
            SpotPairMeta {
                base: Token(1),
                quote: Token(0)
            };
            2
        ];
        ex.spot_orders.quote_halted.insert(Token(0), halted != 0);
        ex.spot_orders.placement_pairs.insert(SpotAsset(0));
        ex.open_orders.counts.insert(user, count);
        for asset in [SpotAsset(0), SpotAsset(1)] {
            for (oid, side, price) in [(8001, Side::Bid, 49000), (8002, Side::Ask, 51000)] {
                ex.spot_orders
                    .book_mut(asset)
                    .append_resting(
                        &InsertOrderRequest {
                            user: [93; 20],
                            oid,
                            side,
                            limit_px: Px(price),
                            sz: Sz(1),
                            timestamp: 0,
                            tif: Tif::Gtc,
                            cloid: None,
                            reduce_only: false,
                        },
                        Sz(1),
                        None,
                        &mut NoopOverflowSink,
                    )
                    .unwrap();
            }
        }
        let mut accounts = AccountState::default();
        accounts.outcomes.split_count = depth;
        accounts
            .rewards
            .spot
            .token_to_max_supply
            .insert(1, u64::MAX);
        for token in [0, 1] {
            let coin = accounts
                .rewards
                .spot
                .user_states
                .entry(user)
                .or_default()
                .entry(token)
                .or_default();
            coin.total = total;
            coin.hold = held;
        }
        let aliases = || AliasTable {
            rows: &[],
            controls: &[],
            buckets: &[],
            seeds: [0; 2],
        };
        let mut gate = Admission {
            overrides: Overrides::Tree(&Default::default()),
            aliases: aliases(),
            restricted: &Default::default(),
            selector: &Default::default(),
            state: &mut Default::default(),
            accounts: &mut accounts,
        };
        let access = OrderAccounts {
            aliases: &aliases(),
            perp_users: &[],
            spot_users: &Default::default(),
        };
        let mut handler = HandlerContext {
            mode_b9a: 1,
            transfer_classes: [(user, 0)].into(),
            ..Default::default()
        };
        let now = ExchangeTime::from_words([0xf6401a, 25, 123456789]).unwrap();
        let order = OrderContext {
            user,
            now,
            activation_time: now,
            activation_counter: 0,
            account_mode: 0,
            counter: 0,
            base_counter: 0,
            markets: Default::default(),
            band: 0.25,
        };
        let mut rows = Vec::new();
        for _ in 0..n {
            let [asset, lots, tif, cross, client] = std::array::from_fn(|_| input.next().unwrap());
            let px: u64 = if cross == 0 {
                50_000
            } else if side == 0 {
                51_000
            } else {
                49_000
            };
            let mut row = [0; 56];
            row[0] = tif as u8;
            row[9] = 2;
            row[16..24].copy_from_slice(&(px * 100).to_le_bytes());
            row[24..32].copy_from_slice(&(lots * 1_000_000).to_le_bytes());
            row[32..36].copy_from_slice(&(10_000 + asset as u32).to_le_bytes());
            row[36] = client as u8;
            row[37..53].copy_from_slice(&std::array::from_fn::<_, 16, _>(|i| i as u8));
            row[53] = (side ^ 1) as u8;
            rows.push(row);
        }
        assert_eq!(input.next(), None);
        let batch = Batch {
            first_market: Market::Spot(0),
            grouping: Grouping::Na,
            rows,
            builder: None,
        };
        let hold =
            |state: &AccountState| state.rewards.spot.user_states[&user][&(side as usize)].hold;
        let mut events = Vec::new();
        let mut applied = 0;
        let result = ex.execute_spot_batch(
            &batch,
            &access,
            SpotBatchContext {
                order: &order,
                admission: &mut gate,
                handler: &mut handler,
                book: &mut Ledgers::default(),
                maker_builders: &mut Default::default(),
                priority_alo: false,
                risk: &mut Disabled,
                settlement: &mut Disabled,
                borrow_sink: &mut NoopOverflowSink,
            },
            None,
            &mut NoopOverflowSink,
            |ex, gate, index, placement| {
                let status = placement
                    .events
                    .iter()
                    .find_map(|e| {
                        if let Book(Status(row)) = e {
                            Some(row)
                        } else {
                            None
                        }
                    })
                    .unwrap();
                applied += 1;
                events.extend([
                    index as u64,
                    status.code as u64,
                    status.order.oid,
                    gate.accounts.outcomes.split_count,
                    ex.placement_counters.attempts,
                    ex.placement_counters.successes,
                    hold(gate.accounts),
                ]);
            },
        );
        let result = match result {
            Ok(v) => v,
            Err(e) => {
                assert_eq!(applied, 0);
                println!("batch {}", e.status().unwrap());
                continue;
            }
        };
        let mut fields = (0..result.replies.len())
            .map(|i| i.to_string())
            .collect::<Vec<_>>();
        fields.push(applied.to_string());
        fields.extend((0..applied).map(|_| "0".to_string()));
        fields.extend([applied, applied].map(|v| v.to_string()));
        fields.extend(events.into_iter().map(|v| v.to_string()));
        print!(
            "{} {} {} {} {} {} {} {}",
            fields.join(" "),
            ex.next_order_id,
            accounts.outcomes.split_count,
            ex.placement_counters.attempts,
            ex.placement_counters.successes,
            ex.open_orders.counts[&user],
            hold(&accounts),
            result.priority_total
        );
        for reply in result.replies {
            match reply {
                Ok(p) => {
                    assert!(p.fill.is_none());
                    print!(
                        " {} 1 {} {}",
                        0x1a2,
                        p.oid,
                        p.client_id.map_or_else(|| "-".to_string(), |id| hex(&id))
                    );
                }
                Err(e @ OrderError::SpotAssetOutOfRange(asset)) => {
                    print!(" {} {}", e.status().unwrap(), asset.0)
                }
                Err(
                    e @ OrderError::SpotBook {
                        external, reason, ..
                    },
                ) => {
                    print!(" {} {external}", e.status().unwrap());
                    match reason {
                        SpotBookReason::Market(code) => print!(" {code}"),
                        SpotBookReason::PostOnlyCross { bid_bits, ask_bits } => {
                            print!(" {} {bid_bits} {ask_bits}", (1u64 << 63) + 6)
                        }
                        SpotBookReason::MinimumNotional { quote, limit_bits } => {
                            assert_eq!(quote, Token(0));
                            print!(" 4 {} {limit_bits}", hex(b"USDC"));
                        }
                    }
                }
                other => panic!("{other:?}"),
            }
        }
        println!();
    }
}
