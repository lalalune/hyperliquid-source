//! RE-010. Node #115 spot fee projection.
use exchange::{
    action_dispatch::{
        accounts::AccountState, fees::SpotFeeScale, set_referrer, sub_accounts::AccountSettings,
    },
    action_wire::user::orders::{Builder, BuilderShare},
    assets::{Side, SpotAsset, SpotPairMeta, Token},
    orchestrator::Exchange,
    spot_match_size::SpotFeeRequest,
};
use std::io::{self, BufRead};

fn main() {
    if std::env::args().nth(1).as_deref() == Some("combined") {
        return combined();
    }
    for line in io::stdin().lock().lines() {
        let [asset,user,taker,side,cross,add,old_cross,old_add,custom,referred,volume,discount,level,scale,multiplier,builder,shares,mode,amount,factor,developer,share,_tree,tracked]:[i128;24]=line.unwrap().split_whitespace().map(|s|s.parse().unwrap()).collect::<Vec<_>>().try_into().unwrap();
        let value = |n: i128| f64::from_bits(n as u64);
        let user = [user as u8; 20];
        let asset = SpotAsset(asset as u64);
        let mut ex = Exchange::new();
        ex.spot_meta.universe = vec![
            SpotPairMeta {
                base: Token(1),
                quote: Token(0)
            };
            8
        ];
        let meta = &mut ex.spot_orders;
        meta.outcome_fee_multiplier = Some(value(multiplier));
        meta.outcome_fee_shares.insert(41, value(share));
        meta.quote_halted
            .insert(Token(u64::from(tracked != 0)), tracked == 2);
        if matches!(scale, 1 | 4) {
            meta.classified.insert(Token(1));
        }
        if matches!(scale, 2..=5) {
            meta.token_outcomes.insert(Token(1), 41);
        }
        let mut accounts = AccountState::default();
        accounts.sub_accounts.default_rates = [0., 0., value(cross), value(add)];
        if custom > 0 {
            let original = [0., 0., 0., 0., 0., 0., value(old_cross), value(old_add)];
            accounts.sub_accounts.settings.insert(
                user,
                AccountSettings {
                    rates: [0., 0., value(cross), value(add), value(level)],
                    factor: value(factor),
                    extra: (custom == 2)
                        .then_some((std::num::NonZeroU32::new(1).unwrap(), original)),
                },
            );
        }
        accounts.fees.referral_discount = value(discount);
        if referred != 0 {
            accounts.referred.insert(
                user,
                set_referrer::User {
                    referrer: Some([7; 20]),
                },
            );
        }
        let volumes = accounts.referrals.volume_rows.entry(user).or_default();
        volumes.insert(0, volume as u64);
        if volume == u64::MAX as i128 {
            volumes.insert(1, 1);
        }
        accounts.fees.discounts = vec![[0.5, 0.125], [1., 0.25], [2., 0.375]];
        accounts.fees.referrer_keep = 0.2;
        for (addr, level) in [(7, 1.), (8, value(developer))] {
            accounts.sub_accounts.settings.insert(
                [addr; 20],
                AccountSettings {
                    rates: [0., 0., 0., 0., level],
                    factor: 1.,
                    extra: None,
                },
            );
        }
        if matches!(scale, 2 | 4 | 5) {
            accounts
                .outcomes
                .outcomes
                .insert(if scale == 5 { 42 } else { 41 }, Default::default());
        }
        let builder = (builder >= 0).then(|| Builder {
            builder: [8; 20],
            fee: builder as u64,
            shares: vec![
                BuilderShare {
                    builder: [0; 20],
                    share: 0
                };
                shares as usize
            ],
        });
        let input = SpotFeeRequest {
            builder: builder.as_ref(),
            asset,
            amount: amount as u64,
            user,
            mode: mode as u8,
            taker: taker != 0,
            side: Side::from_raw_byte(side as u8),
        };
        let kind = match ex.spot_fee_scale(asset, &accounts).unwrap() {
            SpotFeeScale::Ordinary => 0,
            SpotFeeScale::Reduced => 1,
            SpotFeeScale::Outcome { .. } => 2,
        };
        let quote = ex.spot_fee_quote(input, &accounts).unwrap();
        let fee = quote.fees;
        let referral = fee.referral.map(|(addr, v)| {
            assert_eq!(addr, [7; 20]);
            v
        });
        let opt = |v: Option<u64>| v.map_or_else(|| "-".to_string(), |v| v.to_string());
        println!(
            "{} {} {} {} {} {} {} {}",
            kind,
            fee.debit,
            fee.rebate,
            fee.trial,
            fee.distribution[0] as u64,
            fee.distribution[1] as u64,
            opt(referral),
            opt(quote.builder_amount)
        );
    }
}

fn combined() {
    use exchange::{
        assets::{Px, SpotTokenMeta, Sz},
        orderbook::{tif_name_codec::Tif, InsertOrderRequest, OrderRecord},
        perp_match_fees::MatchFees,
        spot_book_entry::SpotBookOrder,
        trading::OrderError,
    };
    for line in io::stdin().lock().lines() {
        let [side,price,asset,remaining,maker_lots,total,hold,reduce,who,other,decimals,missing,_tree,mode,maker_builder,taker_builder]:[u64;16]=line.unwrap().split_whitespace().map(|s|s.parse().unwrap()).collect::<Vec<_>>().try_into().unwrap();
        assert_eq!((who, other, missing), (0, 1, 0));
        let mut ex = Exchange::new();
        ex.spot_orders.quote_halted.insert(Token(asset % 2), false);
        ex.spot_meta.universe = vec![
            SpotPairMeta {
                base: Token(1),
                quote: Token(0)
            };
            8
        ];
        ex.spot_meta.tokens = vec![
            SpotTokenMeta {
                sz_decimals: 1,
                wei_decimals: 1,
            },
            SpotTokenMeta {
                sz_decimals: 1,
                wei_decimals: 1 + decimals as u8,
            },
        ];
        let mut accounts = AccountState::default();
        accounts.sub_accounts.default_rates = [0., 0., 0.00045, 0.0001];
        let user = [1; 20];
        let b = accounts
            .rewards
            .spot
            .user_states
            .entry(user)
            .or_default()
            .entry(side as usize)
            .or_default();
        b.total = total;
        b.hold = hold;
        let side = Side::from_raw_byte(side as u8);
        let pending = SpotBookOrder {
            asset: SpotAsset(asset),
            priority: 0,
            market: false,
            order: InsertOrderRequest {
                oid: 999,
                user,
                side,
                limit_px: Px(price),
                sz: Sz(remaining.max(1)),
                tif: Tif::Gtc,
                reduce_only: false,
                timestamp: 0,
                cloid: None,
            },
        };
        let maker = OrderRecord {
            oid: 888,
            user: [2; 20],
            side: side.opposite(),
            limit_px: Px(price),
            sz: Sz(maker_lots),
            orig_sz: Sz(maker_lots),
            reduce_only: reduce != 0,
            timestamp: 0,
            cloid: None,
            prev: None,
            next: None,
            peer_oid: None,
            parent_oid: None,
            child_oids: Vec::new(),
        };
        let builder = |fee| Builder {
            builder: [8; 20],
            fee,
            shares: vec![],
        };
        let (a, b) = (builder(3), builder(7));
        let fees = MatchFees {
            accounts: &accounts,
            mode: mode as u8,
            maker: (maker_builder != 0).then_some(&a),
            taker: (taker_builder != 0).then_some(&b),
        };
        let mut quotes = Vec::new();
        let output = ex
            .size_spot_match(&pending, &maker, remaining, fees, |q| {
                let charge = ex.spot_fee_quote(q, &accounts)?;
                let f = charge.fees;
                quotes.extend(
                    [
                        f.debit,
                        f.rebate,
                        f.distribution[0] as u64,
                        f.distribution[1] as u64,
                    ]
                    .map(|v| v.to_string()),
                );
                quotes.push(
                    charge
                        .builder_amount
                        .map_or_else(|| "-".to_string(), |v| v.to_string()),
                );
                Ok(())
            })
            .unwrap();
        assert_eq!(
            ex.priced_spot_match(&pending, &maker, remaining, fees)
                .unwrap(),
            output
        );
        let reason = match output.taker_error {
            None => (1u64 << 63) | 27,
            Some(OrderError::Market { external, reason }) => {
                assert_eq!(external, 10000 + asset as u32);
                reason
            }
            e => panic!("{e:?}"),
        };
        print!(
            "{} {} {} {}",
            output.maker as u8, reason, output.taker_lots, output.fill_lots
        );
        for field in quotes {
            print!(" {field}")
        }
        println!()
    }
}
