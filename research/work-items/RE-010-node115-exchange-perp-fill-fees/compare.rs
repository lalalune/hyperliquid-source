//! Node #115 0x44859a0 fee writes and distribution arguments.
use exchange::{
    action_dispatch::{accounts::AccountState, set_referrer, sub_accounts::AccountSettings},
    action_wire::user::orders::{Builder, BuilderShare},
    assets::{PerpAsset, Side},
    clock::ExchangeTime,
    dex_registry::{
        disabled_record::{Date, Time, Timestamp},
        disabled_state_codec::DisabledState,
        registry::Pdi,
        schema::{DexMetadata, Hip3Limits, Hip3Schema, Hip3State},
    },
    fees::PRIVILEGED_OPEN_ORDER_ADDRESSES,
    orchestrator::Exchange,
    perp_fill_fees::FillFeeCounters,
    perp_fill_margin::{FillParticipant, PerpFill},
};
use std::io::{self, BufRead};
fn registry() -> Exchange {
    let stamp = Timestamp {
        date: Date::new(2024, 1).unwrap(),
        time: Time::new(0, 0).unwrap(),
    };
    let mut ex = Exchange::new();
    ex.dex_registry
        .register_main(
            DexMetadata::Main {
                asset_to_recent_oi: vec![],
                override_max_oi_per_second: vec![],
                reset_recent_oi_bucket_guard: vec![],
                assets_at_open_interest_cap: vec![],
            },
            Default::default(),
        )
        .unwrap();
    ex.dex_registry
        .register_hip3(
            DexMetadata::Hip3 {
                schema: Box::new(Hip3Schema {
                    name: "orders".into(),
                    full_name: String::new(),
                    deployer: [0; 20],
                    oracle_updater: None,
                    fee_recipient: None,
                    asset_to_oi_cap: Default::default(),
                    sub_deployers: Default::default(),
                }),
                state: Hip3State {
                    last_settlement_time: stamp,
                    deploy_time: stamp,
                    n_reserve_deployments_used: 0,
                    disabled_state: DisabledState::Na,
                    m: true,
                },
                limits: Hip3Limits {
                    total_oi_cap2: 0,
                    oi_sz_cap_per_perp: 0,
                    max_transfer_ntl2: 0,
                    max_under_initial_margin_transfer_ntl2: 0,
                    daily_px_range: 0,
                    max_n_users_with_positions: 0,
                },
                backstop_liquidator_state: None,
                ss: None,
                df: None,
            },
            Default::default(),
        )
        .unwrap();
    ex
}
fn main() {
    for line in io::stdin().lock().lines() {
        let [asset,user,taker,_side,cross,add,old_cross,old_add,custom,referred,volume,discount,level,scale,multiplier,builder,shares,mode,notional,factor,developer,special,other,second,aggregate,zero]:[i128;26]=line.unwrap().split_whitespace().map(|s|s.parse().unwrap()).collect::<Vec<_>>().try_into().unwrap();
        let value = |n: i128| f64::from_bits(n as u64);
        let user = [user as u8; 20];
        let asset = PerpAsset(asset as u64);
        let mut ex = registry();
        let ch = &mut ex
            .dex_registry
            .get_mut(Pdi(asset.pdi().0 as usize))
            .unwrap()
            .clearinghouse;
        if scale != -2 {
            let mut rows = std::collections::BTreeMap::new();
            if scale >= 0 {
                rows.insert(asset, (value(multiplier), scale as u8));
            }
            ch.fee_scales = Some(rows);
        }
        let mut accounts = AccountState::default();
        accounts.sub_accounts.default_rates = [value(cross), value(add), 0., 0.];
        if custom > 0 {
            let original = [0., 0., 0., 0., value(old_cross), value(old_add), 0., 0.];
            accounts.sub_accounts.settings.insert(
                user,
                AccountSettings {
                    rates: [value(cross), value(add), 0., 0., value(level)],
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
        let participant = |who: i128, addr, amount: i128| FillParticipant {
            user: if who < 0 {
                addr
            } else {
                PRIVILEGED_OPEN_ORDER_ADDRESSES[who as usize]
            },
            builder: (amount >= 0).then(|| Builder {
                builder: [8; 20],
                fee: amount as u64,
                shares: vec![
                    BuilderShare {
                        builder: [0; 20],
                        share: 0
                    };
                    shares as usize
                ],
            }),
            before: 0,
            oid: 1,
            client_id: None,
        };
        let fill = PerpFill {
            sides: [
                participant(special, user, builder),
                participant(other, [9; 20], second),
            ],
            price: notional as u64,
            asset,
            lots: 1,
            notional: notional as u64,
            time: ExchangeTime::MAX,
            taker_side: Side::from_raw_byte(1 - taker as u8),
        };
        let counters = FillFeeCounters {
            aggregate: aggregate as i64,
            zero_fee_volume: zero as u64,
        };
        let Ok(out) = ex.perp_fill_fees(&fill, &accounts, mode as u8, counters) else {
            println!("overflow");
            continue;
        };
        let mut row = vec![out.counters.aggregate as u64, out.counters.zero_fee_volume];
        row.extend(out.distribution.map(|v| v as u64));
        row.extend(out.charges.map(|c| c.map_or(0, |v| v.net as u64)));
        let mut row = row.into_iter().map(|v| v.to_string()).collect::<Vec<_>>();
        for charge in out.charges {
            let Some(c) = charge else {
                row.push("-".into());
                continue;
            };
            let f = c.fees;
            row.extend(
                [
                    f.debit,
                    f.rebate,
                    f.trial,
                    f.distribution[0] as u64,
                    f.distribution[1] as u64,
                ]
                .map(|v| v.to_string()),
            );
            for v in [
                f.referral.map(|(a, n)| {
                    assert_eq!(a, [7; 20]);
                    n
                }),
                c.builder_amount,
            ] {
                row.push(v.map_or("-".into(), |v| v.to_string()));
            }
        }
        println!("{}", row.join(" "));
    }
}
