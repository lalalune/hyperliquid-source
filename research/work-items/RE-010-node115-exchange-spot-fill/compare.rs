//! RE-010. Spot maker to settlement, Linux #115.
use exchange::{
    action_dispatch::{accounts::AccountState, set_referrer, sub_accounts::AccountSettings},
    action_wire::user::orders::Builder,
    assets::{
        OverflowKind, RecordingOverflowSink, Side, SpotAsset, SpotPairMeta, SpotTokenMeta, Token,
    },
    assets::{Px, Sz},
    clock::ExchangeTime,
    orchestrator::Exchange,
    orderbook::{tif_name_codec::Tif, InsertOrderRequest, OrderRecord},
    perp_fill_size::MatchContext,
    spot_book_entry::SpotBookOrder,
    trading::OrderError,
};
use std::io::{self, BufRead};
fn main() {
    let users = [[1; 20], [2; 20], [3; 20], [4; 20]];
    for line in io::stdin().lock().lines() {
        let [side,price,lots,decimals,bid,ask,held,locked,cross,add,first,second,mode,fixed,tracked,base,quote,collected,recipient,_tree,missing,overlap,start,trial,referral,priority,remaining,client,maker_client,hype,hype_price,hype_scale,reduce,owner,oid,resting]:[i128;36]=line.unwrap().split_whitespace().map(|s|s.parse().unwrap()).collect::<Vec<_>>().try_into().unwrap();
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
        ex.spot_meta.tokens[0] = SpotTokenMeta {
            sz_decimals: 8,
            wei_decimals: 8,
        };
        ex.spot_meta.tokens.push(SpotTokenMeta {
            sz_decimals: 2,
            wei_decimals: 2 + hype_scale as u8,
        });
        ex.end_state.special_token = (hype >= 0).then_some(hype as u64);
        ex.token_prices = [
            (Token(0), 1),
            (Token(1), 50000),
            (Token(2), hype_price as u64),
        ]
        .into();
        let now = ExchangeTime::from_words([0xf6401a, 239, 415]).unwrap();
        let i = side as usize;
        let side = Side::from_raw_byte(i as u8);
        let builders = [a.as_ref(), b.as_ref()];
        let maker = OrderRecord {
            oid: resting as u64,
            user: users[if owner == 0 { 1 - i } else { i }],
            side: side.opposite(),
            limit_px: Px(price as u64),
            sz: Sz(lots as u64),
            orig_sz: Sz(lots as u64),
            reduce_only: reduce != 0,
            timestamp: 0,
            cloid: (maker_client != 0).then(|| std::array::from_fn(|k| k as u8)),
            prev: None,
            next: None,
            peer_oid: None,
            parent_oid: None,
            child_oids: vec![],
        };
        let pending = SpotBookOrder {
            asset: SpotAsset(0),
            priority: priority as u32,
            market: false,
            order: InsertOrderRequest {
                oid: oid as u64,
                user: users[i],
                side,
                limit_px: maker.limit_px,
                sz: Sz(remaining.max(1) as u64),
                tif: Tif::Gtc,
                reduce_only: false,
                timestamp: 0,
                cloid: (client != 0).then(|| std::array::from_fn(|k| k as u8 + 16)),
            },
        };
        let mut sink = RecordingOverflowSink::default();
        let context = MatchContext {
            accounts: &mut accounts,
            mode: mode as u8,
            maker: builders[1 - i],
            taker: builders[i],
            time: now,
        };
        let output =
            match ex.match_spot_maker(&pending, &maker, remaining as u64, context, &mut sink) {
                Ok(r) => r,
                Err(OrderError::InvalidLayout) => {
                    println!("invalid");
                    continue;
                }
                Err(e) => panic!("{e:?}"),
            };
        let reason = match output.size.taker_error {
            None => (1u64 << 63) | 27,
            Some(OrderError::Market {
                external: 10000,
                reason,
            }) => reason,
            e => panic!("{e:?}"),
        };
        print!(
            "{} {} {} {}",
            output.size.maker as u8, reason, output.size.taker_lots, output.size.fill_lots
        );
        let reply = if let Some(fill) = output.fill {
            let p = fill.placement;
            assert_eq!(p.lots, output.size.fill_lots);
            let [date, secs, nanos] = fill.time.words();
            print!(
                " {} {} {} {} {date} {secs} {nanos}",
                fill.price, p.asset.0, p.notional, p.second_side as u8
            );
            let opt = |v: Option<u64>| v.map_or_else(|| "-".to_string(), |v| v.to_string());
            for (i, participant) in fill.sides.iter().enumerate() {
                let user = users.iter().position(|u| *u == participant.user).unwrap();
                let cloid = participant.client_id.map_or_else(
                    || "-".to_string(),
                    |c| format!("{:032x}", u128::from_be_bytes(c)),
                );
                print!(
                    " {} {} {} {} {} {} {}",
                    user,
                    participant.oid,
                    participant.before[0],
                    participant.before[1],
                    cloid,
                    opt(p.priority[i]),
                    opt(participant.builder.as_ref().map(|b| b.fee))
                );
            }
            fill.settlement
        } else {
            None
        };
        print!(" / ");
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
