//! RE-010 #3919. Isolated reductions with open orders at clearinghouse +0xa8.
use super::*;
use crate::{
    clock::ExchangeTime,
    margin_acceptance::PositionTerms,
    perp_fill_margin::{FillParticipant, PerpFill},
};
use action_dispatch::account_preparation::Ledgers;
use clearinghouse::leverage_aggregate::{Row, User};
use dex_registry::schema::DexMetadata;
use node115_assets::Side;
use node115_funding_settlement_user::Position;

fn fixture(lots: u64) -> (Exchange, AccountState, PerpFill) {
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
    let house = &mut ex.dex_registry.get_mut(Pdi(0)).unwrap().clearinghouse;
    house.oracle_prices = vec![50_000];
    house.funding.absolute_sizes.insert(0, 800);
    let mut accounts = AccountState::default();
    accounts.sub_accounts.default_rates = [0.0003, 0.0001, 0., 0.];
    accounts.weight_ledger = Some(node115_quantity_source::Context {
        accounts: Default::default(),
        reserves: Default::default(),
        oracles: vec![50_000],
        cap: 4,
    });
    let asset = PerpAsset(0);
    let mut party = |i: u8, before, raw, oid| {
        let user = std::array::from_fn(|k| k as u8 + i);
        let account = house.funding.accounts.entry(user).or_default();
        account.cross_balance = 3_000_000;
        let n = i64::from(i);
        account.positions.insert(
            0,
            Position {
                size: before,
                margin_mode: 1,
                isolated_balance: raw,
                funding_accumulators: [71 + n, 81 + n, 91 + n],
            },
        );
        house.margin.terms.insert(
            (user, asset),
            PositionTerms {
                leverage: 10,
                table_id: 50,
            },
        );
        let row = Row {
            price: 48_000,
            side_values: [10_203_040, 4_000_123],
            side_quantities: [175, 80],
            size: before,
            leverage: 10,
        };
        house.funding.leverage_users.insert(
            user,
            User {
                assets: [(0, row)].into(),
                aggregate: 1_200_000,
            },
        );
        FillParticipant {
            user,
            before,
            oid,
            client_id: None,
            builder: None,
        }
    };
    let ask = party(0, 20, -800_000, 123);
    let bid = party(1, -20, 1_200_000, 456);
    let fill = PerpFill {
        sides: [bid, ask],
        asset,
        price: 50_000,
        lots,
        notional: lots * 50_000,
        time: ExchangeTime::from_words([0x7fff_d6de, 523, 71000]).unwrap(),
        taker_side: Side::Bid,
    };
    (ex, accounts, fill)
}

#[test]
fn partial_reduction_updates_the_existing_reserve_after_fees() {
    let (mut ex, accounts, fill) = fixture(10);
    let result = ex.apply_perp_fill_positions(&fill, &accounts, 0).unwrap();
    assert_eq!(result.fees.charges.map(|f| f.unwrap().net), [150, 50]);
    let house = &ex.dex_registry.get(Pdi(0)).unwrap().clearinghouse;
    assert!(house.margin.leverage_index.is_empty());
    for (side, cash, raw, size, reserve) in [
        (0, 3_099_925, 599_925, -10, 1_316_606),
        (1, 3_099_975, -400_025, 10, 1_200_000),
    ] {
        let user = fill.sides[side].user;
        let account = &house.funding.accounts[&user];
        let position = &account.positions[&0];
        assert_eq!(
            (
                account.cross_balance,
                position.isolated_balance,
                position.size
            ),
            (cash, raw, size)
        );
        let index = &house.funding.leverage_users[&user];
        assert_eq!((index.assets[&0].size, index.aggregate), (size, reserve));
    }
}

#[test]
fn full_close_publishes_the_remaining_order_reserve() {
    let (mut ex, mut accounts, fill) = fixture(20);
    ex.apply_perp_fill_positions(&fill, &accounts, 0).unwrap();
    for (side, cash, reserve) in [(0, 3_199_700, 1_433_212), (1, 3_199_900, 1_199_998)] {
        let user = fill.sides[side].user;
        publish_user(
            &ex,
            &mut Ledgers::default(),
            &mut accounts,
            fill.asset,
            user,
        )
        .unwrap();
        let ledger = accounts.weight_ledger.as_ref().unwrap();
        assert_eq!(ledger.accounts[&user].base, cash);
        assert_eq!(ledger.accounts[&user].positions[0].size, 0);
        assert_eq!(ledger.reserves.get(&user), Some(&reserve));
    }
}

#[test]
fn existing_margin_user_wins_even_on_asset_miss() {
    let (mut ex, mut accounts, fill) = fixture(10);
    let user = fill.sides[0].user;
    let house = &mut ex.dex_registry.get_mut(Pdi(0)).unwrap().clearinghouse;
    let shadow = house.funding.leverage_users[&user].clone();
    house.margin.leverage_index.insert(
        user,
        User {
            assets: Default::default(),
            aggregate: 43,
        },
    );
    ex.apply_perp_fill_positions(&fill, &accounts, 0).unwrap();
    let house = &ex.dex_registry.get(Pdi(0)).unwrap().clearinghouse;
    assert_eq!(house.funding.leverage_users[&user], shadow);
    assert!(house.margin.leverage_index[&user].assets.is_empty());
    publish_user(
        &ex,
        &mut Ledgers::default(),
        &mut accounts,
        fill.asset,
        user,
    )
    .unwrap();
    assert_eq!(accounts.weight_ledger.unwrap().reserves[&user], 43);
}

#[test]
fn publish_user_keeps_positions_sorted_ascending_by_key() {
    let (mut ex, mut accounts, fill) = fixture(10);
    let user = fill.sides[0].user;
    let house = &mut ex.dex_registry.get_mut(Pdi(0)).unwrap().clearinghouse;
    house.oracle_prices = vec![50_000, 60_000, 70_000];
    for asset_id in [1u64, 2u64] {
        house
            .funding
            .accounts
            .get_mut(&user)
            .unwrap()
            .positions
            .insert(
                asset_id,
                Position {
                    size: (asset_id as i64) * 5,
                    margin_mode: 0,
                    isolated_balance: 0,
                    funding_accumulators: [0, 0, 0],
                },
            );
        house.margin.terms.insert(
            (user, PerpAsset(asset_id)),
            PositionTerms {
                leverage: 10,
                table_id: 50,
            },
        );
    }

    let mut ledgers = Ledgers::default();
    for asset_id in [0u64, 2u64, 1u64] {
        publish_user(&ex, &mut ledgers, &mut accounts, PerpAsset(asset_id), user).unwrap();
    }

    let positions = &accounts.weight_ledger.as_ref().unwrap().accounts[&user].positions;
    let keys: Vec<u64> = positions.iter().map(|p| p.key).collect();
    assert_eq!(keys, vec![0, 1, 2]);
    for expected in [0u64, 1, 2] {
        assert_eq!(
            positions.binary_search_by_key(&expected, |p| p.key),
            Ok(expected as usize)
        );
    }
}
