//! RE-010. Spot fill fee ledger and volume projection, Linux #115.
use exchange::{
    action_dispatch::{accounts::AccountState, schedule_cancel::Volume, vault::netting::Fees},
    action_wire::user::orders::{Builder, BuilderShare},
    assets::{
        OverflowKind, RecordingOverflowSink, Side, SpotAsset, SpotPairMeta, SpotTokenMeta, Token,
    },
    clock::ExchangeTime,
    fees::FeeCell,
    orchestrator::Exchange,
    placement::PlacementFill,
    spot_fees::SpotCharge,
    spot_fill::{SpotFill, SpotFillParticipant},
    spot_settlement::SpotSettlement,
};
use std::io::{self, BufRead};

fn main() {
    let users: [[u8; 20]; 6] = std::array::from_fn(|i| [1 + i as u8; 20]);
    let day = 0xf6401a;
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut v = line.split_whitespace();
        let mut missing = Vec::new();
        let [side,price,lots,quote,path,rate,decimals,tracked,class,factor,taker,present,debit,rebate,trial,referral,payment,shares,alias,seed,asset,_tree]:[u64;22]=std::array::from_fn(|i|match v.next().unwrap(){"-1"=>{missing.push(i);0},s=>s.parse().unwrap()});
        let mut ex = Exchange::new();
        let mut accounts = AccountState::default();
        ex.spot_meta.tokens = [(8, 8), (2, 5), (2, 2 + decimals as u8)]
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
        if !missing.contains(&5) {
            ex.token_prices.insert(
                Token(if quote == 0 || path & 1 != 0 {
                    quote
                } else {
                    1
                }),
                rate,
            );
        }
        ex.spot_orders.outcome_fee_multiplier = Some(f64::from_bits(factor));
        if tracked != 0 {
            ex.spot_orders.quote_halted.insert(Token(1), false);
        }
        if class == 1 {
            ex.spot_orders.classified.insert(Token(1));
        }
        if class == 2 {
            ex.spot_orders.token_outcomes.insert(Token(1), 41);
        }
        if path & 1 != 0 {
            ex.spot_orders.volumes.priced_quotes.insert(Token(2));
        }
        if path & 2 != 0 {
            ex.spot_orders.volumes.priced_bases.insert(Token(1));
        }
        if seed != 0 {
            for &user in &users {
                ex.fee_ledger.primary_cells.insert(
                    (user, quote),
                    FeeCell {
                        extra_credit: seed,
                        credit: seed,
                        primary_paid: seed,
                        net_fee: seed,
                        protocol_fee: seed,
                    },
                );
                ex.fee_ledger.secondary_credits.insert((user, quote), seed);
                accounts
                    .referrals
                    .volume_rows
                    .entry(user)
                    .or_default()
                    .insert(quote, seed);
            }
            let sum = Volume {
                scaled: seed,
                raw: seed,
            };
            for &user in &users[..2] {
                ex.open_orders.volumes.spot.insert(user, sum);
                ex.spot_orders.volumes.daily.insert((user, day), [seed; 2]);
            }
            ex.spot_orders.volumes.totals.insert(day, sum);
        }
        let i = side as usize;
        let mut charges = [SpotCharge {
            fees: Fees::default(),
            builder_amount: None,
        }; 2];
        charges[i] = SpotCharge {
            fees: Fees {
                debit,
                rebate,
                trial,
                referral: (!missing.contains(&15))
                    .then_some((users[if alias != 0 { i } else { 2 }], referral)),
                distribution: [0; 2],
            },
            builder_amount: (!missing.contains(&16)).then_some(payment),
        };
        let fill = SpotFill {
            placement: PlacementFill {
                asset: SpotAsset(asset),
                lots,
                notional: price.wrapping_mul(lots),
                priority: [None; 2],
                second_side: taker != 0,
            },
            price,
            time: ExchangeTime::from_words([day, 25, 123456789]).unwrap(),
            sides: std::array::from_fn(|j| SpotFillParticipant {
                user: users[j],
                oid: 10 + j as u64,
                client_id: None,
                before: [0, 0],
                builder: (i == j && !missing.contains(&16)).then(|| Builder {
                    builder: users[if alias != 0 { 1 - i } else { 3 }],
                    fee: 0,
                    shares: [25000, 50000, 25000]
                        .into_iter()
                        .take(shares as usize)
                        .enumerate()
                        .map(|(idx, share)| BuilderShare {
                            share,
                            builder: users[if alias != 0 { idx % 2 } else { 4 + idx % 2 }],
                        })
                        .collect(),
                }),
            }),
            settlement: (present != 0).then_some(SpotSettlement {
                charges,
                fee_deficits: [false; 2],
            }),
        };
        let mut sink = RecordingOverflowSink::default();
        ex.credit_spot_fill(
            &mut accounts,
            &fill,
            Side::from_raw_byte(side as u8),
            &mut sink,
        )
        .unwrap();
        let primary = users.map(|user| ex.fee_ledger.primary_cells.get(&(user, quote)));
        let secondary = users.map(|user| ex.fee_ledger.secondary_credits.get(&(user, quote)));
        let volumes = [users[0], users[1]].map(|user| ex.open_orders.volumes.spot.get(&user));
        let daily = [users[0], users[1]].map(|user| ex.spot_orders.volumes.daily.get(&(user, day)));
        let totals = ex.spot_orders.volumes.totals.get(&day);
        let mut log: String = sink
            .events
            .iter()
            .map(|event| match event {
                OverflowKind::UnsignedAdd => 'a',
                OverflowKind::UnsignedSub => 's',
                _ => unreachable!(),
            })
            .collect();
        if log.is_empty() {
            log.push('-');
        }
        print!(
            "{} {} {} {} {} {log}",
            mask(&primary),
            mask(&secondary),
            mask(&volumes),
            mask(&daily),
            totals.is_some() as u8
        );
        for (idx, cell) in primary.into_iter().enumerate() {
            let c = cell.copied().unwrap_or_default();
            assert_eq!(
                accounts
                    .referrals
                    .volume_rows
                    .get(&users[idx])
                    .and_then(|r| r.get(&quote))
                    .copied()
                    .unwrap_or_default(),
                c.extra_credit
            );
            print!(
                " {} {} {} {} {} {}",
                c.extra_credit,
                c.credit,
                c.primary_paid,
                c.net_fee,
                c.protocol_fee,
                secondary[idx].copied().unwrap_or_default()
            );
        }
        for v in volumes {
            let v = v.copied().unwrap_or_default();
            print!(" {} {}", v.scaled, v.raw);
        }
        for lane in daily {
            let [a, b] = lane.copied().unwrap_or_default();
            print!(" {a} {b}");
        }
        let t = totals.copied().unwrap_or_default();
        println!(" {} {}", t.scaled, t.raw);
    }
}

fn mask<T>(values: &[Option<T>]) -> u64 {
    values
        .iter()
        .enumerate()
        .fold(0, |n, (i, v)| n | ((v.is_some() as u64) << i))
}
