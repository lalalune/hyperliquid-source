//! RE-010. Spot outcome charges, Linux #115.
use exchange::{
    action_dispatch::{accounts::AccountState, set_referrer, sub_accounts::AccountSettings},
    action_dispatch::{
        outcome::{Outcome, Owner},
        vault::netting::Fees,
    },
    action_wire::user::orders::Builder,
    action_wire::user::orders::BuilderShare,
    assets::{
        OverflowKind, RecordingOverflowSink, Side, SpotAsset, SpotPairMeta, SpotTokenMeta, Token,
    },
    clock::ExchangeTime,
    orchestrator::Exchange,
    placement::PlacementFill,
    spot_fees::SpotCharge,
    spot_fill::{SpotFill, SpotFillParticipant},
    spot_settlement::SpotSettlement,
};
use std::io::{self, BufRead};
fn main() {
    let users = [[1; 20], [2; 20], [3; 20], [4; 20]];
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut input = line.split_whitespace();
        let [side,price,lots,quote,asset,tracked,scale,multiplier,share,owner,alias,taker,mode,builder,shares,cross,add,referral,trial,total,hold,recipient,deployer,pool,_tree,old,empty]:[i128;27]=std::array::from_fn(|_|input.next().unwrap().parse().unwrap());
        let mut ex = Exchange::new();
        let quote = quote as u64;
        let index = side as usize;
        ex.spot_meta.universe = vec![
            SpotPairMeta {
                base: Token(1),
                quote: Token(quote)
            };
            4
        ];
        ex.spot_meta.tokens = [(8, 8), (2, 5), (2, 4)]
            .map(|(sz_decimals, wei_decimals)| SpotTokenMeta {
                sz_decimals,
                wei_decimals,
            })
            .into();
        ex.spot_orders.outcome_fee_multiplier = Some(f64::from_bits(multiplier as u64));
        if tracked != 0 {
            ex.spot_orders.quote_halted.insert(Token(1), false);
        }
        if quote == 0 {
            ex.spot_orders.quote_halted.insert(Token(0), false);
        }
        if scale == 1 || scale == 4 {
            ex.spot_orders.classified.insert(Token(1));
        }
        if deployer >= 0 {
            ex.spot_orders.deployer_shares.insert(
                Token(quote),
                (users[if alias != 0 { index } else { 3 }], deployer as u64),
            );
        }
        let mut accounts = AccountState::default();
        let rates = [
            0.,
            0.,
            f64::from_bits(cross as u64),
            f64::from_bits(add as u64),
        ];
        accounts.sub_accounts.default_rates = rates;
        accounts.fees.referral_discount = 0.125;
        accounts.fees.referrer_keep = 0.2;
        for (i, &user) in users.iter().enumerate() {
            if i < 2 {
                let mut old = [0.; 8];
                old[6] = 0.002;
                old[7] = 0.001;
                accounts.sub_accounts.settings.insert(
                    user,
                    AccountSettings {
                        rates: [0., 0., rates[2], rates[3], 0.],
                        factor: 1.,
                        extra: (trial != 0).then_some((std::num::NonZeroU32::MIN, old)),
                    },
                );
                if referral != 0 {
                    accounts.referred.insert(
                        user,
                        set_referrer::User {
                            referrer: Some([7; 20]),
                        },
                    );
                }
            }
            if i == index && empty != 0 {
                continue;
            }
            let cell = accounts
                .rewards
                .spot
                .user_states
                .entry(user)
                .or_default()
                .entry(quote as usize)
                .or_default();
            cell.total = if i == index { total } else { recipient } as u64;
            cell.hold = if i == index { hold } else { 0 } as u64;
            cell.entry_ntl = 901 + i as u64;
        }
        if scale != 1 {
            ex.spot_orders.token_outcomes.insert(Token(1), 41);
            if scale != 3 {
                let owner = match owner {
                    1 => Owner::Deployed(users[if alias != 0 { index } else { 2 }]),
                    0 => Owner::Canonical,
                    _ => Owner::Unset,
                };
                accounts.outcomes.outcomes.insert(
                    41,
                    Outcome {
                        owner,
                        tokens: [1, 3],
                        ..Default::default()
                    },
                );
                ex.spot_orders
                    .outcome_fee_shares
                    .insert(41, f64::from_bits(share as u64));
            }
        }
        if pool != 0 {
            for token in [quote, 1] {
                accounts
                    .rewards
                    .spot
                    .token_fees_collected
                    .insert(token as usize, pool as u64);
            }
        }
        let prior = (old != 0).then_some(SpotCharge {
            fees: Fees {
                debit: 83,
                rebate: 19,
                trial: 7,
                distribution: [11, 12],
                referral: None,
            },
            builder_amount: None,
        });
        let fill = SpotFill {
            placement: PlacementFill {
                asset: SpotAsset(asset as u64),
                lots: lots as u64,
                notional: (price * lots) as u64,
                priority: [None; 2],
                second_side: taker != 0,
            },
            price: price as u64,
            time: ExchangeTime::from_words([0xf6401a, 25, 123456789]).unwrap(),
            sides: std::array::from_fn(|j| SpotFillParticipant {
                user: users[j],
                oid: 10 + j as u64,
                client_id: None,
                before: [0, 0],
                builder: (builder >= 0).then(|| Builder {
                    builder: [8; 20],
                    fee: builder as u64,
                    shares: (0..shares)
                        .map(|_| BuilderShare {
                            builder: [6; 20],
                            share: 10_000,
                        })
                        .collect(),
                }),
            }),
            settlement: prior.map(|charge| SpotSettlement {
                charges: [charge; 2],
                fee_deficits: [false; 2],
            }),
        };
        let mut sink = RecordingOverflowSink::default();
        let result = ex
            .charge_spot_outcome(
                &mut accounts,
                &fill,
                Side::from_raw_byte(side as u8),
                mode as u8,
                &mut sink,
            )
            .unwrap();
        let mut logs: String = sink
            .events
            .iter()
            .map(|event| match event {
                OverflowKind::UnsignedAdd => 'a',
                OverflowKind::UnsignedSub => 's',
                _ => unreachable!(),
            })
            .collect();
        if logs.is_empty() {
            logs.push('-')
        }
        let mut credits = 0u64;
        for (i, user) in users.iter().enumerate() {
            if let Some(row) = accounts.rewards.credited_tokens.get(user) {
                for t in row {
                    credits |= 1 << (i * 2 + usize::from(*t == 1));
                }
            }
        }
        let fees = &accounts.rewards.spot.token_fees_collected;
        let mask =
            2 * u8::from(fees.contains_key(&1)) + u8::from(fees.contains_key(&(quote as usize)));
        let deficits = 2 * u8::from(result.fee_deficits[0]) + u8::from(result.fee_deficits[1]);
        print!("{mask} {credits} {deficits} {logs}");
        for user in users {
            if let Some(cell) = accounts
                .rewards
                .spot
                .user_states
                .get(&user)
                .and_then(|r| r.get(&(quote as usize)))
            {
                print!(" {} {} {}", cell.total, cell.hold, cell.entry_ntl);
            } else {
                print!(" - - -");
            }
        }
        for t in [quote, 1] {
            print!(" {}", fees.get(&(t as usize)).copied().unwrap_or_default());
        }
        let opt = |v: Option<u64>| v.map_or_else(|| "-".to_string(), |v| v.to_string());
        for i in 0..2 {
            let Some(charge) = (if i == index { result.charge } else { prior }) else {
                print!(" -");
                continue;
            };
            let f = charge.fees;
            print!(
                " {} {} {} {} {} {} {}",
                opt(f.referral.map(|(addr, v)| {
                    assert_eq!(addr, [7; 20]);
                    v
                })),
                f.debit,
                f.rebate,
                f.trial,
                f.distribution[0] as u64,
                f.distribution[1] as u64,
                opt(charge.builder_amount)
            );
        }
        println!();
    }
}
