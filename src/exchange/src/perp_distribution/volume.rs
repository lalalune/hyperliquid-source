//! RE-010 #3919. The per-user stores at 0x4489e9f and 0x4489ecf.
use super::*;
use crate::{clock::ExchangeTime, perp_fill_margin::FillParticipant};
use action_dispatch::schedule_cancel::Volume;
use dex_registry::{
    disabled_state_codec::DisabledState,
    schema::{Hip3Limits, Hip3Schema, Hip3State},
};
use node115_assets::{
    qtys::{OverflowKind, RecordingOverflowSink},
    Side, Token,
};
use node115_fees::PRIVILEGED_OPEN_ORDER_ADDRESSES;

fn fixture(asset: PerpAsset) -> (Exchange, AccountState, PerpFill, SettledPerpFill) {
    let mut ex = Exchange::new();
    ex.dex_registry
        .register_main(
            DexMetadata::Main {
                asset_to_recent_oi: vec![],
                override_max_oi_per_second: vec![],
                reset_recent_oi_bucket_guard: Default::default(),
                assets_at_open_interest_cap: Default::default(),
            },
            Default::default(),
        )
        .unwrap();
    ex.dex_registry
        .register_hip3(
            DexMetadata::Hip3 {
                schema: Box::new(Hip3Schema {
                    name: "abc".into(),
                    full_name: String::new(),
                    deployer: [0x33; 20],
                    oracle_updater: None,
                    fee_recipient: None,
                    asset_to_oi_cap: Default::default(),
                    sub_deployers: Default::default(),
                }),
                state: Hip3State {
                    last_settlement_time: ExchangeTime::MAX.into(),
                    deploy_time: ExchangeTime::MAX.into(),
                    n_reserve_deployments_used: 0,
                    disabled_state: DisabledState::Na,
                    m: true,
                },
                limits: Hip3Limits {
                    total_oi_cap2: 0,
                    oi_sz_cap_per_perp: 0,
                    max_transfer_ntl2: 0,
                    max_under_initial_margin_transfer_ntl2: 0,
                    daily_px_range: std::num::NonZeroU64::MIN,
                    max_n_users_with_positions: 0,
                },
                backstop_liquidator_state: None,
                ss: None,
                df: None,
            },
            Default::default(),
        )
        .unwrap();
    let dex = &mut ex
        .dex_registry
        .get_mut(Pdi(asset.pdi().0 as usize))
        .unwrap()
        .clearinghouse;
    dex.quote_token = Token(17);
    dex.hip3_fee_price = Some(0.75);
    let mut accounts = AccountState::default();
    accounts.vaults.price = Some(1.25);
    let party = |user, oid| FillParticipant {
        user,
        oid,
        before: 0,
        builder: None,
        client_id: None,
    };
    let fill = PerpFill {
        sides: [
            party(std::array::from_fn(|i| 0x40 + i as u8), 1),
            party(PRIVILEGED_OPEN_ORDER_ADDRESSES[0], 2),
        ],
        asset,
        price: 50_000,
        lots: 200,
        notional: 10_000_000,
        time: ExchangeTime::MAX,
        taker_side: Side::Bid,
    };
    let fees = ex
        .perp_fill_fees(&fill, &accounts, 0, Default::default())
        .unwrap();
    assert!(fees.charges[0].is_some() && fees.charges[1].is_none());
    let settled = SettledPerpFill {
        applied: AppliedPerpFill {
            fees,
            reports: vec![],
        },
        distribution: PerpDistribution {
            payments: vec![],
            fee_value: 0,
        },
    };
    (ex, accounts, fill, settled)
}

#[test]
fn scaled_perp_volume_opens_the_next_resting_slot() {
    let (mut ex, mut accounts, fill, settled) = fixture(PerpAsset(0));
    let user = fill.sides[0].user;
    ex.open_orders.counts.insert(user, 1_000);
    ex.open_orders.volumes.perpetual.push(
        [(
            user,
            Volume {
                scaled: 499_998_750,
                raw: 2_000,
            },
        )]
        .into(),
    );
    ex.open_orders.volumes.perpetual.push(Default::default());
    assert!(!ex.open_orders.allows_rest(user, false));
    let mut sink = RecordingOverflowSink::default();
    ex.credit_perp_fill(&mut accounts, &fill, &settled.applied, &mut sink)
        .unwrap();
    assert_eq!(accounts.referrals.volume_rows[&user][&17], 1_250);
    assert!(ex.open_orders.allows_rest(user, false));
    assert!(!ex.open_orders.allows_rest(user, true));
    let all = &ex.open_orders.volumes.perpetual;
    assert_eq!(
        all[0][&user],
        Volume {
            scaled: 500_000_000,
            raw: 3_250
        }
    );
    assert!(all[1].is_empty());
    assert!(sink.events.is_empty());
}

#[test]
fn named_dex_counts_the_fee_exempt_side_and_keeps_raw_separate() {
    let (mut ex, mut accounts, fill, settled) = fixture(PerpAsset(10_000));
    let mut sink = RecordingOverflowSink::default();
    ex.credit_perp_fill(&mut accounts, &fill, &settled.applied, &mut sink)
        .unwrap();
    assert_eq!(accounts.referrals.volume_rows[&fill.sides[0].user][&17], 75);
    assert!(!accounts
        .referrals
        .volume_rows
        .contains_key(&fill.sides[1].user));
    let all = &ex.open_orders.volumes.perpetual;
    assert_eq!(all.len(), 2);
    assert!(all[0].is_empty());
    for side in &fill.sides {
        assert_eq!(
            all[1][&side.user],
            Volume {
                scaled: 75,
                raw: 750
            }
        );
    }
    assert!(sink.events.is_empty());
}

#[test]
fn saturation_reports_both_overflows_even_for_an_exempt_side() {
    let (mut ex, mut accounts, fill, settled) = fixture(PerpAsset(10_000));
    let user = fill.sides[1].user;
    let start = u64::MAX - 3;
    ex.open_orders.volumes.perpetual = vec![
        Default::default(),
        [(
            user,
            Volume {
                scaled: start,
                raw: start,
            },
        )]
        .into(),
    ];
    let mut sink = RecordingOverflowSink::default();
    ex.credit_perp_fill(&mut accounts, &fill, &settled.applied, &mut sink)
        .unwrap();
    assert_eq!(sink.events, [OverflowKind::UnsignedAdd; 2]);
    assert_eq!(
        ex.open_orders.volumes.perpetual[1][&user],
        Volume {
            scaled: u64::MAX,
            raw: u64::MAX
        }
    );
}
