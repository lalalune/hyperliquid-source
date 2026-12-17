//! Compare both DEX and spot projections around a controlled market operation.
use exchange::{
    action_dispatch::{
        account_preparation::{Dex, DexLedger, DexPosition, Ledgers, NamedDex},
        account_windows::{Limits, Record},
        accounts::AccountState,
        aliases::{AliasTable, Overrides},
        selection::{Admission, HandlerContext},
        set_referrer::Moment,
    },
    assets::{PerpAsset, Side},
    clearinghouse::{leverage_aggregate::User, spot_clearinghouse::SpotTokenSpec},
    dex_registry::{
        disabled_record::{Date, Time, Timestamp},
        disabled_state_codec::DisabledState,
        registry::Pdi,
        schema::{DexMetadata, Hip3Limits, Hip3Schema, Hip3State},
    },
    funding_settlement_user::Position,
    margin_acceptance::PositionTerms,
    modify_window_admission::{PackedTime, Window},
    orchestrator::Exchange,
    placement::{Placement, PlacementRequest},
    trading::{OrderError, PreparedOrder, PreparedType},
    Address,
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

fn order<A>(asset: A, side: Side) -> PreparedOrder<A> {
    PreparedOrder {
        asset,
        lots: 7,
        price: 300,
        side,
        reduce_only: false,
        order_type: PreparedType::Limit(2),
        client_id: None,
    }
}

fn placed<A>() -> Placement<A> {
    Placement {
        oid: 77,
        client_id: None,
        fills: vec![],
        check_resting_priority: false,
    }
}

fn projection(ex: &Exchange, state: &AccountState, book: &Ledgers<'_>, user: Address) -> String {
    let mut cash = [0; 2];
    let mut aggregate = [0; 2];
    for i in 0..2 {
        let house = &ex.dex_registry.get(Pdi(i)).unwrap().clearinghouse;
        let (ledger, total) = if i == 0 {
            (
                state.weight_ledger.as_ref().unwrap(),
                state.vaults.aggregate,
            )
        } else {
            (&book.other[&i].ledger, book.other[&i].aggregate)
        };
        cash[i] = house.funding.accounts[&user].cross_balance;
        assert_eq!(cash[i], ledger.accounts[&user].base);
        assert_eq!(
            ledger.reserves.get(&user).copied().unwrap_or(0),
            house.margin.leverage_index[&user].aggregate
        );
        let position = house.funding.accounts[&user]
            .positions
            .get(&(i as u64 * 10000));
        let live = &ledger.accounts[&user].positions;
        assert_eq!(live.len(), usize::from(position.is_some()));
        if let Some(row) = position {
            assert_eq!(
                (live[0].size, live[0].tag),
                (row.size, u32::from(row.margin_mode))
            );
        }
        aggregate[i] = house.fill_fee_counters.aggregate;
        assert_eq!(aggregate[i], total);
    }
    let spot = &state.rewards.spot.user_states[&user][&0];
    format!(
        "{} {} {} {} {} {}",
        cash[0], cash[1], aggregate[0], aggregate[1], spot.total, spot.hold
    )
}

fn main() {
    let user: Address = std::array::from_fn(|i| i as u8);
    for line in io::stdin().lock().lines() {
        let [mode,slot,_,side,flags,after,error,depth,count,now,first,second,moves,free,cap,used,main,named,_,reserve,change,size,isolated,divisor,oracle,ceiling,revised,initial,existing]:[i128;29]=line.unwrap().split_whitespace().map(|s|s.parse().unwrap()).collect::<Vec<_>>().try_into().unwrap();
        let mut ex = registry();
        let side = Side::from_raw_byte(side as u8);
        ex.global_settings.dex_abstraction_enabled = flags & 4 != 0;
        let mut snapshot = Ledgers::default();
        let ctx = HandlerContext {
            transfer_classes: [(user, mode as u8)].into(),
            flag_7b8: flags & 1 != 0,
            flag_7b9: flags & 2 != 0,
            account_limits: Some(Limits {
                periods_ms: [1000, 60000],
                maxima: [first as u64, second as u64],
            }),
            now: Moment::new(719163, now as u32, 0),
            ..Default::default()
        };
        let mut state = AccountState::default();
        state.vaults.aggregate = used as i64;
        state.vaults.price = Some(1.);
        state.rewards.spot.tokens.push(SpotTokenSpec {
            name: "USD".into(),
            sz_decimals: 0,
            wei_decimals: 6,
        });
        for (i, cash) in [main, named].into_iter().enumerate() {
            let house = &mut ex.dex_registry.get_mut(Pdi(i)).unwrap().clearinghouse;
            house.fill_fee_counters.aggregate = used as i64;
            house
                .funding
                .accounts
                .entry(user)
                .or_default()
                .cross_balance = cash as i64;
            house.margin.leverage_index.insert(
                user,
                User {
                    assets: Default::default(),
                    aggregate: reserve as u64,
                },
            );
            let mut ledger = DexLedger {
                accounts: Default::default(),
                reserves: [(user, reserve as u64)].into(),
                oracles: vec![oracle as i64],
                cap: ceiling as u8,
            };
            ledger.accounts.entry(user).or_default().base = cash as i64;
            if i == slot as usize && existing != 0 {
                let key = i as u64 * 10000;
                ledger
                    .accounts
                    .get_mut(&user)
                    .unwrap()
                    .positions
                    .push(DexPosition {
                        key,
                        size: initial as i64,
                        divisor: divisor as u32,
                        tag: isolated as u32,
                    });
                house
                    .funding
                    .accounts
                    .get_mut(&user)
                    .unwrap()
                    .positions
                    .insert(
                        key,
                        Position {
                            size: initial as i64,
                            margin_mode: isolated as u8,
                            isolated_balance: 0,
                            funding_accumulators: [0; 3],
                        },
                    );
                house.margin.terms.insert(
                    (user, PerpAsset(key)),
                    PositionTerms {
                        leverage: divisor as u32,
                        table_id: 50,
                    },
                );
            }
            snapshot.dexes.push(Dex { index: i, token: 0 });
            if cap >= 0 {
                snapshot.caps.insert(i, cap as i64);
            }
            if i == 0 {
                state.weight_ledger = Some(ledger);
            } else {
                snapshot.other.insert(
                    i,
                    NamedDex {
                        ledger,
                        aggregate: used as i64,
                        price: 1.,
                    },
                );
            }
        }
        state.outcomes.split_count = depth as u64;
        state.windows.moves = moves as u64;
        state.windows.accepted = count as u64;
        state.windows.users.insert(
            user,
            Record {
                windows: [Window {
                    count: count as u64,
                    time: PackedTime {
                        year_ordinal_flags: 0xf6401a,
                        seconds: 25,
                        nanos: 0,
                    },
                }; 2],
                moves: moves as u64,
                accepted: count as u64,
            },
        );
        for token in 0..1 {
            let row = state
                .rewards
                .spot
                .user_states
                .entry(user)
                .or_default()
                .entry(token)
                .or_default();
            row.total = free as u64 + 5;
            row.hold = 5;
        }
        let mut gate = Admission {
            aliases: AliasTable {
                rows: &[],
                controls: &[],
                buckets: &[],
                seeds: [0; 2],
            },
            overrides: Overrides::Tree(&Default::default()),
            selector: &Default::default(),
            restricted: &Default::default(),
            state: &mut Default::default(),
            accounts: &mut state,
        };
        let mut start = "- - - - - -".to_string();
        let asset = PerpAsset(slot as u64 * 10000);
        let item = order(asset, side);
        let r = PlacementRequest {
            user,
            index: 0,
            order: &item,
            builder: None,
            bid: 0,
        };
        let reply = ex.place_in_account(&r, &mut gate, &ctx, &mut snapshot, |ex, g, b, _| {
            start = projection(ex, g.accounts, b, user);
            ex.global_settings.dex_abstraction_enabled = after != 0;
            if error != 0 {
                return Err((1_u64 << 63) | 9);
            }
            let house = &mut ex
                .dex_registry
                .get_mut(Pdi(slot as usize))
                .unwrap()
                .clearinghouse;
            let a = house.funding.accounts.get_mut(&user).unwrap();
            a.cross_balance += change as i64;
            a.positions.insert(
                asset.0,
                Position {
                    size: size as i64,
                    margin_mode: isolated as u8,
                    isolated_balance: 0,
                    funding_accumulators: [0; 3],
                },
            );
            house.margin.terms.insert(
                (user, asset),
                PositionTerms {
                    leverage: divisor as u32,
                    table_id: 50,
                },
            );
            house
                .margin
                .leverage_index
                .get_mut(&user)
                .unwrap()
                .aggregate = revised as u64;
            Ok(placed())
        });
        match reply {
            Ok(v) => print!("418 {}", v.oid),
            Err(OrderError::Market { external, reason }) => print!("200 {external}.{reason}"),
            Err(e) => print!("{} 0", e.status().unwrap()),
        }
        println!(
            " {} {} {} {start} {}",
            state.outcomes.split_count,
            state.windows.accepted,
            state.windows.moves,
            projection(&ex, &state, &snapshot, user)
        );
    }
}
