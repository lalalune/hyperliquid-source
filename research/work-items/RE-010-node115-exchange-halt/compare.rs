use exchange::{
    action_dispatch::{accounts::AccountState, schedule_cancel::Volumes},
    action_wire::user::{nested::perp::HaltTrading, Aqav2Role},
    aqav2::Aqav2Authorization,
    assets::{Pdi, PerpAsset, PerpAssetMeta, PerpMeta, Token},
    clock::ExchangeTime,
    dex_registry::{
        disabled_record::{Date, Time, Timestamp},
        disabled_state_codec::DisabledState,
        registry::{Pdi as Slot, RegistryError},
        schema::{DexMetadata, Hip3Limits, Hip3Schema, Hip3State},
    },
    halt::{HaltError, HaltOutcome},
    orchestrator::Exchange,
    outcome::OutcomeDeployers,
    stake_requirement::{Chain, StakeInputs},
};
use node115_staking::SnapshotStore;
use std::io::{self, BufRead};

fn timestamp(date: u32, sec: u32, ns: u32) -> Timestamp {
    let stamp = Timestamp {
        date: Date::new((date as i32) >> 13, ((date >> 4) & 511) as u16).unwrap(),
        time: Time::new(sec, ns).unwrap(),
    };
    assert_eq!(ExchangeTime::from(stamp).words(), [date, sec, ns]);
    stamp
}

fn market(pdi: u64, names: &[&str]) -> PerpMeta {
    PerpMeta::new(
        Pdi(pdi),
        names
            .iter()
            .map(|name| PerpAssetMeta {
                name: name.to_string(),
                sz_decimals: 0,
                max_leverage: 1,
            })
            .collect(),
    )
}

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let (coin, data) = line.split_once('|').unwrap();
        let mut it = data.split_whitespace().map(|s| s.parse::<u64>().unwrap());
        let mut read = || it.next().unwrap();
        let is_halted = read() != 0;
        let chain = [Chain::Local, Chain::Sandbox, Chain::Testnet, Chain::Mainnet][read() as usize];
        let disabled_state = DisabledState::from_tag(read() as u8).unwrap();
        let mut user = [7u8; 20];
        user[19] = 1;
        let deployer = if read() == 0 { user } else { [0; 20] };
        let amount = read();
        let member = read();
        let last_settlement_time = timestamp(read() as u32, read() as u32, read() as u32);
        let now = ExchangeTime::from_words([read() as u32, read() as u32, read() as u32]).unwrap();
        let pdi = read();
        let mode = read();
        let mut caller = user;
        caller[19] = 2;
        let mut sub_deployers = exchange::dex_registry::sub_deployers::SubDeployers::default();
        if mode >= 3 {
            use exchange::dex_registry::sub_deployers::Hip3DeployAction;
            let mut grant = caller;
            if mode == 5 {
                grant[19] = 3;
            }
            let action = if mode == 4 {
                Hip3DeployAction::SetFeeRecipient
            } else {
                Hip3DeployAction::HaltTrading
            };
            sub_deployers.grant(action, grant);
        }
        if mode <= 1 {
            caller = deployer;
        }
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
                        deploy_time: timestamp(0xfd0016, 0, 20),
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
        exchange
            .dex_registry
            .get_mut(Slot(0))
            .unwrap()
            .clearinghouse
            .perp_meta = market(0, &["BTC", "ETH", ":foo", &"x".repeat(100), "abc:A"]);
        exchange
            .dex_registry
            .get_mut(Slot(1))
            .unwrap()
            .clearinghouse
            .perp_meta = market(
            pdi,
            &[
                "abc:B",
                "abc:A",
                "abc:A",
                "abc:A:B",
                "abc:",
                &format!("abc:{}", "x".repeat(96)),
                "abc:金",
            ],
        );
        for k in it.map(PerpAsset) {
            assert!(exchange
                .dex_registry
                .get_mut(Slot(k.pdi().0 as usize))
                .unwrap()
                .clearinghouse
                .halted_perps
                .insert(k));
        }
        if member != 0 {
            exchange.aqav2_roles.insert(
                user,
                Aqav2Authorization {
                    token: Token(0),
                    role: Aqav2Role::Technical,
                },
            );
        }
        let mut accounts = AccountState::default();
        accounts.staking.user_balances.insert(user, amount);
        let inputs = StakeInputs {
            now,
            chain,
            accounts: &accounts,
            volumes: &Volumes::default(),
            subaccounts: &[],
            tokens: &[],
            validators: &SnapshotStore::default(),
            outcome_deployers: &OutcomeDeployers::Small(Default::default()),
        };
        let mut callback = "-".to_string();
        let mut payload = "-".to_string();
        let action = HaltTrading { coin, is_halted };
        let collect = |e: &mut Exchange, k: PerpAsset| {
            assert!(e
                .dex_registry
                .get(Slot(k.pdi().0 as usize))
                .unwrap()
                .clearinghouse
                .halted_perps
                .contains(&k));
            k
        };
        let process = |_: &mut Exchange, k: PerpAsset, collected: PerpAsset| {
            assert_eq!(k, collected);
            callback = k.0.to_string();
        };
        let result = if mode == 0 {
            exchange.halt_trading_after_admission(&action, caller, &inputs, collect, process)
        } else {
            exchange.halt_trading(&action, caller, &inputs, collect, process)
        };
        let status = match result {
            Ok(HaltOutcome::Halted) => "inserted".to_string(),
            Ok(HaltOutcome::Resumed) => "resumed".into(),
            Ok(HaltOutcome::Unchanged) => "unchanged".into(),
            Err(HaltError::Registry(RegistryError::UnknownPdi {
                pdi: Slot(2),
                len: 2,
            })) => "panic".into(),
            Err(error) => {
                let tag = error.tag().unwrap();
                if let HaltError::UnknownCoin(name) = error {
                    if !name.is_empty() {
                        payload = name.bytes().map(|b| format!("{b:02x}")).collect();
                    }
                }
                tag.to_string()
            }
        };
        print!("{status} {callback} {payload}");
        let DexMetadata::Hip3 { state, .. } = &exchange.dex_registry.get(Slot(1)).unwrap().metadata
        else {
            unreachable!()
        };
        for word in ExchangeTime::from(state.last_settlement_time).words() {
            print!(" {word}");
        }
        for dex in exchange.dex_registry.iter() {
            for key in &dex.clearinghouse.halted_perps {
                print!(" {}", key.0)
            }
        }
        println!();
    }
}
