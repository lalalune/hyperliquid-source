//! RE-010. Ordinary spot consumer through the last record, Linux #115.
use exchange::{
    action_dispatch::accounts::AccountState,
    assets::{Side, SpotAsset, SpotPairMeta, SpotTokenMeta, Token},
    clock::ExchangeTime,
    orchestrator::Exchange,
    orderbook::level_change_record::{replacement, Input, Route},
    placement::{Placement, PlacementFill},
    spot_consumer::SpotConsumerStep::*,
    spot_fill::{SpotFill, SpotFillParticipant},
    spot_fill_events::{SpotExecutionEvent::*, SpotPlacement},
    spot_placement_events::SpotBookEvent::*,
};
use std::io::{self, BufRead};
fn charge(s: &mut AccountState, f: &SpotFill, side: Side, mode: Option<u8>) {
    let user = f.sides[side.as_u8() as usize].user;
    let cell = s
        .rewards
        .spot
        .user_states
        .get_mut(&user)
        .unwrap()
        .get_mut(&1)
        .unwrap();
    let p = f.placement;
    let (action, left, right) = if mode.is_some() {
        ("O", p.asset.0, f.price)
    } else {
        ("F", f.price, p.asset.0)
    };
    print!(
        "{action} {} {} {left} {right} {} {} {} {} {} {} ",
        side.as_u8(),
        user[0] - 1,
        p.lots,
        p.notional,
        p.second_side as u8,
        f.sides[0].oid,
        f.sides[1].oid,
        cell.entry_ntl
    );
    if let Some(m) = mode {
        print!("{m} ");
    }
    cell.entry_ntl = cell
        .entry_ntl
        .wrapping_add(if mode.is_some() { 19 } else { 7 });
}

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut args = line.split_whitespace().map(|s| s.parse::<u64>().unwrap());
        let [asset, quote, price, lots, rate, start, cash, basis, cost, class, mode, flip, alias] =
            std::array::from_fn(|_| args.next().unwrap());
        let asset = SpotAsset(asset);
        let mut ex = Exchange::new();
        ex.spot_meta.tokens = [(8, 8), (2, 5), (2, 4)]
            .map(|(sz_decimals, wei_decimals)| SpotTokenMeta {
                sz_decimals,
                wei_decimals,
            })
            .into();
        ex.spot_meta.universe = vec![
            SpotPairMeta {
                base: Token(1),
                quote: Token(quote)
            };
            4
        ];
        ex.token_prices.insert(Token(quote), rate);
        if class == 1 {
            ex.spot_orders.classified.insert(Token(1));
        }
        if class >= 2 {
            ex.spot_orders
                .token_outcomes
                .insert(Token(if class == 5 { 3 } else { 1 }), 41);
        }
        let mut accounts = AccountState::default();
        for i in 0..2 {
            let row = accounts
                .rewards
                .spot
                .user_states
                .entry([i + 1; 20])
                .or_default();
            for (j, old) in [basis, cost].into_iter().enumerate() {
                let cell = row.entry(j + 1).or_default();
                cell.total = 700 + j as u64;
                cell.hold = 100 + j as u64;
                cell.entry_ntl = old + i as u64;
            }
        }
        let fills: Vec<_> = (0..5)
            .map(|k| {
                let price = price.wrapping_add(k);
                let lots = lots + k;
                SpotFill {
                    placement: PlacementFill {
                        asset,
                        lots,
                        notional: price.wrapping_mul(lots),
                        priority: [None; 2],
                        second_side: flip != 0,
                    },
                    price,
                    time: ExchangeTime::from_words([0xf6401a, 25, 123456789]).unwrap(),
                    sides: std::array::from_fn(|i| SpotFillParticipant {
                        user: [if alias != 0 { 1 } else { 1 + i as u8 }; 20],
                        oid: 1000 + k + 100 * i as u64,
                        client_id: None,
                        builder: None,
                        before: [start + 10 * i as u64 + k, cash + 10 * i as u64 + k],
                    }),
                    settlement: None,
                }
            })
            .collect();
        let events = args
            .map(|code| {
                let fill = (code / 20) as usize;
                match code % 20 {
                    2 => Book(Level(
                        replacement(
                            Input {
                                old_size: 9,
                                new_size: 2,
                                object_b0: 0,
                                caller_word: 0,
                                object_f0: 0,
                                identity_f8: [1; 20],
                                byte_d2: 0,
                            },
                            Route::Spot,
                        )
                        .unwrap(),
                    )),
                    3 => Book(StatusEnd),
                    6 => Trade {
                        fill,
                        flags: [false, true],
                    },
                    tag @ (8 | 9) => Participant {
                        fill,
                        side: Side::from_raw_byte((tag - 8) as u8),
                        price: fills[fill].price ^ 13,
                    },
                    10 => Collection {
                        asset,
                        removals: if flip == 0 {
                            Default::default()
                        } else {
                            (0..3)
                                .map(|i| ([1 + i as u8; 20], (10..=10 + i).collect()))
                                .collect()
                        },
                    },
                    _ => unreachable!(),
                }
            })
            .collect();
        let mut p = SpotPlacement {
            events,
            reply: Ok(Placement {
                oid: 1000,
                client_id: None,
                fills: fills.iter().map(|f| f.placement).collect(),
                check_resting_priority: false,
            }),
            fills,
        };
        let saved = p.fills.clone();
        ex.consume_spot_events(&mut accounts, &mut p, mode as u8, |_, s, step| {
            match step {
                Outcome { mode, fill, side } => charge(s, fill, side, Some(mode)),
                FeeCredit { fill, side } => charge(s, fill, side, None),
                Release { event, prior_base } => {
                    match event {
                        Book(Level(rec)) => print!("R 2 {} ", rec.prefix[8].unwrap()),
                        Book(StatusEnd) => print!("R 3 {} ", (1u64 << 63) + 2),
                        Trade { fill, .. } => print!(
                            "R 6 {} {} ",
                            saved[*fill].placement.asset.0, saved[*fill].price
                        ),
                        Participant { side, price, .. } => {
                            print!("R 1 {} {price} 1 {} ", side.as_u8(), prior_base.unwrap())
                        }
                        Collection { asset, .. } => print!("R 9 {} ", asset.0),
                        _ => unreachable!(),
                    }
                    for i in [1, 2] {
                        print!("{} ", s.rewards.spot.user_states[&[i; 20]][&1].entry_ntl);
                    }
                }
            }
            Ok(())
        })
        .unwrap();
        assert_eq!(p.fills, saved);
        assert_eq!(p.reply.unwrap().fills.len(), saved.len());
        print!("D {} {}", p.events.capacity(), p.events.len());
        for i in [1, 2] {
            for t in [1, 2] {
                let b = &accounts.rewards.spot.user_states[&[i; 20]][&t];
                print!(" {} {} {}", b.total, b.hold, b.entry_ntl);
            }
        }
        println!();
    }
}
