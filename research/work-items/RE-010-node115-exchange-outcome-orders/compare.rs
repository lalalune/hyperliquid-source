//! RE-010 outcome order replay. Book inserts include trades at both side prices.
use exchange::{
    action_dispatch::{
        accounts::AccountState,
        aliases::AliasTable,
        checks::Market,
        order_batch::Batch,
        outcome::{Outcome, Question},
    },
    action_wire::{
        delay::{DelayConfig, OrderWire},
        user::orders::Grouping,
    },
    assets::{NoopOverflowSink, Px, Side, SpotAsset, SpotPairMeta, SpotTokenMeta, Sz, Token},
    builder_fees::OrderAccounts,
    clearinghouse::spot_clearinghouse::{SpotBalance, SpotTokenSpec},
    clock::ExchangeTime,
    orchestrator::Exchange,
    orderbook::{tif_name_codec::Tif, InsertOrderRequest, UnboundedRiskOracle},
    trading::{OrderContext, OrderError},
};
use std::io::{self, BufRead};
fn bytes<const N: usize>(s: &str) -> [u8; N] {
    assert_eq!(s.len(), 2 * N);
    std::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
}

fn put(ex: &mut Exchange, asset: SpotAsset, levels: [u64; 3]) {
    let book = ex.spot_orders.book_mut(asset);
    let [bid, ask, last] = levels;
    let mut risk = UnboundedRiskOracle::default();
    for (oid, side, price) in [
        (1, Side::Ask, last),
        (2, Side::Bid, last),
        (3, Side::Bid, bid),
        (4, Side::Ask, ask),
    ] {
        if price == 0 {
            continue;
        }
        book.insert_order(
            InsertOrderRequest {
                oid,
                user: [0x40 + oid as u8; 20],
                side,
                limit_px: Px(price),
                sz: Sz(1),
                tif: Tif::Gtc,
                reduce_only: false,
                timestamp: 0,
                cloid: None,
            },
            &mut risk,
            &mut NoopOverflowSink,
        )
        .unwrap();
    }
    assert_eq!(book.last_trade_px().map_or(0, |p| p.0), last);
}

fn main() {
    let now = ExchangeTime::from_words([0x7fff_d6de, 0, 5]).unwrap();
    let config = DelayConfig {
        cap_priority: false,
        minimum_delay: 0.0,
        default_delay: 0.5,
        maximum_priority: 1.0,
    };
    let accounts = OrderAccounts {
        aliases: &AliasTable {
            rows: &[],
            controls: &[],
            buckets: &[],
            seeds: [0; 2],
        },
        perp_users: &[],
        spot_users: &Default::default(),
    };
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut items = line.split_whitespace();
        let mut ex = Exchange::new();
        let mut state = AccountState::default();
        let mut next = || items.next().unwrap().parse::<u64>().unwrap();
        let other = [next(), next(), next()];
        let side = next() as usize;
        state.outcomes.paused = next() != 0;
        let association = next();
        let layout = next();
        let total = next();
        let tokens = if side == 0 { [1, 3] } else { [3, 1] };
        if layout != 5 {
            state.outcomes.outcomes.insert(
                41,
                Outcome {
                    tokens,
                    ..Default::default()
                },
            );
        }
        for (i, t) in [1, 3].into_iter().enumerate() {
            let mut indices = vec![i];
            if layout == i as u64 + 1 {
                indices.clear();
            }
            state.outcomes.token_spot_pairs.insert(t, indices);
            ex.spot_orders
                .token_outcomes
                .insert(Token(t as u64), 41 + u64::from(layout == 3 + i as u64));
            ex.spot_meta.universe.push(SpotPairMeta {
                base: Token(t as u64),
                quote: Token(0),
            });
        }
        if association > 0 {
            state.outcomes.associations.insert(41, 71);
            state.outcomes.questions.insert(
                71,
                Question {
                    fallback: 40 + association,
                    ..Default::default()
                },
            );
        }
        let user = bytes(items.next().unwrap());
        state
            .rewards
            .spot
            .user_states
            .entry(user)
            .or_default()
            .insert(
                1,
                SpotBalance {
                    total,
                    hold: total / 2,
                    entry_ntl: 127,
                },
            );
        let mut next = || items.next().unwrap().parse::<i128>().unwrap();
        let sz_decimals = next() as u8;
        let wei_decimals = next() as u8;
        let quote = next() as u8;
        let base = SpotTokenMeta {
            sz_decimals,
            wei_decimals,
        };
        ex.spot_meta.tokens = vec![
            SpotTokenMeta {
                sz_decimals: quote,
                wei_decimals: quote,
            },
            base,
            SpotTokenMeta {
                sz_decimals: 2,
                wei_decimals: 4,
            },
            base,
        ];
        state.rewards.spot.tokens.push(SpotTokenSpec {
            name: "USDC".into(),
            sz_decimals: quote,
            wei_decimals: quote,
        });
        if let Ok(v) = u64::try_from(next()) {
            ex.spot_orders.quote_halted.insert(Token(0), v != 0);
        }
        if let Ok(v) = u64::try_from(next()) {
            state.rewards.spot.token_to_max_supply.insert(1, v);
        }
        if next() != 0 {
            state.vaults.rows.insert(user, Default::default());
        }
        if next() != 0 {
            ex.spot_orders.classified.insert(Token(1));
        }
        let levels = [next() as u64, next() as u64, next() as u64];
        put(&mut ex, SpotAsset(0), levels);
        put(&mut ex, SpotAsset(1), other);
        let context = OrderContext {
            user,
            markets: Default::default(),
            now,
            band: f64::from_bits(next() as u64),
            activation_time: now,
            activation_counter: u64::from(next() == 0),
            account_mode: 0,
            counter: 0,
            base_counter: 0,
        };
        let mode = next();
        let bid = next() as u32;
        let grouping = match mode {
            0 => Grouping::Na,
            1 => Grouping::NormalTpsl,
            2 => Grouping::PositionTpsl,
            3 => Grouping::P(bid),
            _ => unreachable!(),
        };

        assert_eq!((next(), next(), next()), (-1, 1000, 0));
        state.staking.user_balances.insert(user, next() as u64);
        ex.end_state.special_token = Some(next() as u64);
        let batch = Batch {
            first_market: Market::Spot(0),
            rows: items.map(bytes).collect(),
            grouping,
            builder: None,
        };
        let prices = ex.spot_order_prices(SpotAsset(0), &state).unwrap();
        print!("{} {} {} ", prices.reference, prices.bid, prices.ask);
        let wires: Vec<_> = batch.rows.iter().copied().map(OrderWire).collect();
        let answer = config
            .order_seconds(&wires, bid)
            .map_err(|e| OrderError::Status(e as u16))
            .and_then(|_| ex.validate_spot_orders(&batch, &context, &accounts, &state));
        let status = answer
            .as_ref()
            .err()
            .map(|e| e.status().unwrap())
            .unwrap_or(0x1a2);
        print!("{status}");
        match answer {
            Ok(rows) => {
                for row in &rows {
                    print!(" ");
                    for byte in row.prepared_row() {
                        print!("{byte:02x}");
                    }
                }
            }
            Err(error) => match error {
                OrderError::Market { external, reason } => print!(" {external} {reason}"),
                OrderError::TradingMode(n) => print!(" {n}"),
                OrderError::Notional { limit_bits } => print!(" {limit_bits}"),
                OrderError::Band { percent_bits } => print!(" {percent_bits}"),
                OrderError::MissingMidpoint { external } => print!(" {external}"),
                OrderError::AssetOutOfRange(a) => print!(" {}", a.0),
                OrderError::UnsupportedSpot(s) => {
                    print!(" ");
                    for b in s.bytes() {
                        print!("{b:02x}");
                    }
                }
                OrderError::OutcomePaused(reason) => print!(" {reason}"),
                OrderError::MinimumNotional {
                    external,
                    quote,
                    limit_bits,
                } => {
                    let name = &state.rewards.spot.tokens[quote.0 as usize].name;
                    print!(" {external} {} ", name.len());
                    for b in name.bytes() {
                        print!("{b:02x}");
                    }
                    print!(" {limit_bits}");
                }
                OrderError::Status(_) => (),
                e => panic!("{e:?}"),
            },
        };

        println!();
    }
}
