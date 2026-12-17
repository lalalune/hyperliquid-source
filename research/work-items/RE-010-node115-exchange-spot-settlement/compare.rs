//! RE-010. Spot fill settlement, Linux #115.
use exchange::{
    action_dispatch::{accounts::AccountState, set_referrer, sub_accounts::AccountSettings},
    action_wire::user::orders::Builder,
    assets::{
        OverflowKind, RecordingOverflowSink, Side, SpotAsset, SpotPairMeta, SpotTokenMeta, Token,
    },
    orchestrator::Exchange,
    spot_settlement::SpotTrade,
};
use std::io::{self, BufRead};
fn main() {
    let users = [[1; 20], [2; 20], [3; 20], [4; 20]];
    for line in io::stdin().lock().lines() {
        let [side,price,lots,decimals,bid,ask,held,locked,cross,add,first,second,mode,fixed,tracked,base,quote,collected,recipient,_tree,missing,overlap,start,trial,referral]:[i128;25]=line.unwrap().split_whitespace().map(|s|s.parse().unwrap()).collect::<Vec<_>>().try_into().unwrap();
        let mut ex = Exchange::new();
        ex.spot_meta.universe = vec![SpotPairMeta {
            base: Token(1),
            quote: Token(0),
        }];
        ex.spot_meta.tokens = [0, decimals as u8]
            .map(|wei_decimals| SpotTokenMeta {
                sz_decimals: 0,
                wei_decimals,
            })
            .into();
        if fixed != 0 {
            ex.spot_orders.outcome_fee_multiplier = Some(1.5);
            ex.spot_orders.classified.insert(Token(1));
        }
        ex.spot_orders.quote_halted.insert(Token(0), false);
        if tracked != 0 {
            ex.spot_orders.quote_halted.insert(Token(1), false);
        }
        for (index, share) in [quote, base].into_iter().enumerate() {
            if share >= 0 {
                ex.spot_orders.deployer_shares.insert(
                    Token(index as u64),
                    (
                        users[if overlap != 0 { 1 - index } else { index + 2 }],
                        share as u64,
                    ),
                );
            }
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
            if missing == i as i128 + 1 {
                continue;
            }
            let row = accounts.rewards.spot.user_states.entry(user).or_default();
            for t in 0..2 {
                let cell = row.entry(t).or_default();
                cell.total = if i == t {
                    if i == 0 {
                        bid
                    } else {
                        ask
                    }
                } else if i > 1 {
                    recipient
                } else {
                    start
                } as u64;
                cell.hold = if i == t {
                    if i == 0 {
                        held
                    } else {
                        locked
                    }
                } else {
                    0
                } as u64;
                cell.entry_ntl = 59 + i as u64;
            }
        }
        if collected != 0 {
            for i in 0..2 {
                accounts
                    .rewards
                    .spot
                    .token_fees_collected
                    .insert(i, collected as u64);
            }
        }
        let builder = |fee: i128| {
            (fee >= 0).then(|| Builder {
                builder: [8; 20],
                fee: fee as u64,
                shares: vec![],
            })
        };
        let (a, b) = (builder(first), builder(second));
        let trade = SpotTrade {
            asset: SpotAsset(0),
            price: price as u64,
            lots: lots as u64,
            taker_side: Side::from_raw_byte(side as u8),
            sides: [(users[0], a.as_ref()), (users[1], b.as_ref())],
        };
        let mut sink = RecordingOverflowSink::default();
        let reply = ex
            .settle_spot_fill(&mut accounts, trade, mode as u8, &mut sink)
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
                    credits |= 1 << (i * 2 + t);
                }
            }
        }
        let mask = reply.map_or(0, |r| {
            u8::from(r.fee_deficits[0]) * 2 + u8::from(r.fee_deficits[1])
        });
        print!(
            "{} {} {} {}",
            if reply.is_some() { 3 } else { 0 },
            credits,
            mask,
            logs
        );
        for (i, user) in users.iter().enumerate() {
            let Some(row) = accounts.rewards.spot.user_states.get(user) else {
                assert_eq!(missing, 1 + i as i128);
                print!(" - - - -");
                continue;
            };
            for t in 0..2 {
                let cell = &row[&t];
                assert_eq!(cell.entry_ntl, 59 + i as u64);
                print!(" {} {}", cell.total, cell.hold);
            }
        }
        for t in 0..2 {
            let total = accounts.rewards.spot.token_fees_collected.get(&t);
            assert_eq!(total.is_some(), reply.is_some() || collected != 0);
            print!(" {}", total.copied().unwrap_or(0));
        }
        if let Some(r) = reply {
            let opt = |v: Option<u64>| v.map_or_else(|| "-".to_string(), |v| v.to_string());
            for charge in r.charges {
                let fees = charge.fees;
                let referral = fees.referral.map(|(addr, v)| {
                    assert_eq!(addr, [7; 20]);
                    v
                });
                print!(
                    " {} {} {} {} {} {} {}",
                    opt(referral),
                    fees.debit,
                    fees.rebate,
                    fees.trial,
                    fees.distribution[0] as u64,
                    fees.distribution[1] as u64,
                    opt(charge.builder_amount)
                );
            }
        } else {
            print!(" - -")
        }
        println!()
    }
}
