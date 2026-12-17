use exchange::{
    assets::{Pdi, PerpAsset, PerpAssetMeta, PerpMeta},
    clock::ExchangeTime,
    dex_registry::{
        disabled_record::{Date, Time, Timestamp},
        disabled_state_codec::DisabledState,
        registry::Pdi as Slot,
        schema::{DexMetadata, Hip3Limits, Hip3Schema, Hip3State},
        sub_deployers::{Hip3DeployAction, SubDeployers},
    },
    halt::PerpDeployError,
    orchestrator::Exchange,
    Address,
};
use std::io::{self, BufRead};

fn key(n: u8) -> Address {
    let mut k = [7; 20];
    k[19] = n;
    k
}

fn output(s: &str) -> String {
    if s.is_empty() {
        return "_".into();
    }
    s.bytes().map(|b| format!("{b:02x}")).collect()
}
fn decode(s: &str) -> String {
    if s == "_" {
        return String::new();
    }
    String::from_utf8(
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect(),
    )
    .unwrap()
}

fn disable(exchange: &mut Exchange, name: &str, caller: Address) -> String {
    match exchange.disable_dex(name, caller) {
        Ok(()) => "418 -".into(),
        Err(PerpDeployError::IndexOverflow) => "panic -".into(),
        Err(e) => {
            let msg = match &e {
                PerpDeployError::Message(s) => output(s),
                _ => "-".into(),
            };
            format!("{} {msg}", e.tag().unwrap())
        }
    }
}

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut it = line.split_whitespace();
        let mut num = || it.next().unwrap().parse::<u32>().unwrap();
        let mode = num();
        let disabled_state = DisabledState::from_tag(num() as u8).unwrap();
        let n = num() as usize;
        let name = decode(it.next().unwrap());
        let pdi = it.next().unwrap().parse::<u64>().unwrap();
        let keys = it
            .map(|k| PerpAsset(k.parse::<u64>().unwrap()))
            .collect::<std::collections::BTreeSet<_>>();
        let deployer = key(1);
        let mut sub_deployers = SubDeployers::default();
        sub_deployers.grant(
            if mode == 2 {
                Hip3DeployAction::HaltTrading
            } else {
                Hip3DeployAction::DisableDex
            },
            key(if mode == 3 { 3 } else { 2 }),
        );
        let caller = if mode == 0 { deployer } else { key(2) };
        let last_settlement_time = Timestamp {
            date: Date::new(2024, 184).unwrap(),
            time: Time::new(60, 500).unwrap(),
        };
        let mut exchange = Exchange::new();
        exchange
            .dex_registry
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
        exchange
            .dex_registry
            .register_hip3(
                DexMetadata::Hip3 {
                    schema: Box::new(Hip3Schema {
                        name: "abc".into(),
                        full_name: String::new(),
                        deployer,
                        oracle_updater: None,
                        fee_recipient: None,
                        asset_to_oi_cap: Default::default(),
                        sub_deployers,
                    }),
                    state: Hip3State {
                        last_settlement_time,
                        deploy_time: Timestamp {
                            date: Date::new(2024, 1).unwrap(),
                            ..last_settlement_time
                        },
                        n_reserve_deployments_used: 0,
                        disabled_state,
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

        let ch = &mut exchange
            .dex_registry
            .get_mut(Slot(1))
            .unwrap()
            .clearinghouse;
        ch.perp_meta = PerpMeta::new(
            Pdi(pdi),
            (0..n)
                .map(|i| PerpAssetMeta {
                    name: format!("abc:{i}"),
                    sz_decimals: 0,
                    max_leverage: 1,
                })
                .collect(),
        );
        ch.halted_perps = keys.clone();
        let map = keys.iter().map(|k| (*k, ())).collect();
        for i in 0..n {
            if let Some(k) = Pdi(pdi).perp_checked(i as u64) {
                assert_eq!((lookup::LOOKUP)(&map, &k).is_some(), keys.contains(&k));
            }
        }
        let first = disable(&mut exchange, &name, caller);
        let second = if first == "418 -" {
            disable(&mut exchange, &name, caller)
        } else {
            "- -".into()
        };
        let slot = exchange.dex_registry.get(Slot(1)).unwrap();
        let DexMetadata::Hip3 { state, .. } = &slot.metadata else {
            unreachable!()
        };
        assert!(state.m);
        assert_eq!(slot.clearinghouse.halted_perps, keys);
        print!("{first} {second} {}", state.disabled_state as u8);
        if first == "panic -" {
            println!();
            continue;
        }
        for ns in [499, 500, 501] {
            let now = ExchangeTime::from(Timestamp {
                time: Time::new(60, ns).unwrap(),
                ..last_settlement_time
            });
            for mode in [false, true] {
                print!(" {}", exchange.hip3_stake_units(deployer, now, mode));
            }
        }
        println!();
    }
}
