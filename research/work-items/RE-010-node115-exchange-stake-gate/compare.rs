use exchange::{action_wire::user::Aqav2Role, aqav2::Aqav2Authorization};
use exchange::{
    assets::{MetaError, SpotPairMeta, Token},
    clock::ExchangeTime,
    dex_registry::{
        disabled_record::{Date, Time, Timestamp},
        disabled_state_codec::DisabledState,
        schema::{DexMetadata, Hip3Limits, Hip3Schema, Hip3State},
    },
    orchestrator::Exchange,
    outcome::{OutcomeDeployerRecord, OutcomeDeployers},
};
use node115_staking::{EpochSnapshot, SnapshotStore, ValidatorEntry};

fn timestamp([date, sec, ns]: [u32; 3]) -> Timestamp {
    let result = Timestamp {
        date: Date::new((date as i32) >> 13, ((date >> 4) & 511) as u16).unwrap(),
        time: Time::new(sec, ns).unwrap(),
    };
    assert_eq!(ExchangeTime::from(result).words(), [date, sec, ns]);
    result
}

use exchange::action_dispatch::{
    accounts::AccountState,
    schedule_cancel::{Volume, Volumes},
};
use exchange::stake_requirement::{
    Chain, SpotStakeToken, StakeCheckOutcome, StakeInputs, StakeRequirement,
};
use node115_staking::{link_staking_state::Link, JailingTime, UserDelegation};
use std::io::{self, BufRead};

fn key(n: u64) -> [u8; 20] {
    let mut k = [7; 20];
    k[19] = n.try_into().unwrap();
    k
}

fn opt(value: Option<u64>) -> String {
    value.map(|x| x.to_string()).unwrap_or_else(|| "-".into())
}

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace().map(|s| s.parse::<u64>().unwrap());
        let mut read = || fields.next().unwrap();
        let extra = StakeRequirement::ALL.get(read() as usize).copied();
        let chain = [Chain::Local, Chain::Sandbox, Chain::Testnet, Chain::Mainnet][read() as usize];
        let user = key(1);
        let mut accounts = AccountState::default();
        let link = read();
        let tag = read() as u8;
        if link != 0 {
            accounts
                .staking_links
                .insert(key(link), Link { tag, peer: key(9) });
        }
        let children: Vec<_> = (2..2 + read()).map(key).collect();
        let mut volumes = Volumes::default();
        let dexs = read();
        for i in 0..=dexs {
            let owner = read();
            let row = Volume {
                scaled: read(),
                raw: read(),
            };
            let map = if i == dexs {
                &mut volumes.spot
            } else {
                volumes.perpetual.push(Default::default());
                volumes.perpetual.last_mut().unwrap()
            };
            if owner != 0 {
                map.insert(key(owner), row);
            }
        }
        let owner = read();
        let liquid = read();
        let pending = read();
        let stake = &mut accounts.staking;
        if owner != 0 {
            stake.user_balances.insert(key(owner), liquid);
            stake.pending_withdrawals.insert(key(owner), pending);
            let rows = stake.user_delegations.entry(key(owner)).or_default();
            for i in 0..read() {
                let amount = read();
                let locked_until = JailingTime {
                    major: 0,
                    seconds: 0,
                    nanos: 0,
                };
                rows.insert(
                    key(i + 10),
                    UserDelegation {
                        amount,
                        locked_until,
                    },
                );
            }
        } else {
            assert_eq!(read(), 0);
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
        let now = [read() as u32, read() as u32, read() as u32];
        let member = read();
        let outcome = read();
        let validator = read();
        let missing = read();
        let n = read();
        for i in 0..n {
            let deployer = key(read());
            let disabled_state = DisabledState::from_tag(read() as u8).unwrap();
            let deploy_time = timestamp([read() as u32, read() as u32, read() as u32]);
            exchange
                .dex_registry
                .register_hip3(
                    DexMetadata::Hip3 {
                        schema: Box::new(Hip3Schema {
                            name: i.to_string(),
                            full_name: String::new(),
                            deployer,
                            oracle_updater: None,
                            fee_recipient: None,
                            asset_to_oi_cap: Default::default(),
                            sub_deployers: Default::default(),
                        }),
                        state: Hip3State {
                            last_settlement_time: timestamp(now),
                            deploy_time,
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
        }
        let now = ExchangeTime::from_words(now).unwrap();
        if member != 0 {
            exchange.aqav2_roles.insert(
                key(member),
                Aqav2Authorization {
                    token: Token(0),
                    role: Aqav2Role::Technical,
                },
            );
        }
        let mut outcome_deployers = OutcomeDeployers::Small(Default::default());
        if outcome != 0 {
            let mut record = OutcomeDeployerRecord([0; 0x50]);
            record.0[0x4c] = u8::from(outcome != 1);
            outcome_deployers.insert(if outcome == 3 { key(2) } else { user }, record);
        }
        let epoch = (1 << 33) + 13;
        let mut validators = SnapshotStore::new(epoch);
        if validator != 0 {
            validators.insert_snapshot(EpochSnapshot {
                epoch,
                entries: vec![ValidatorEntry {
                    key: [0; 32],
                    signer: key(validator),
                    hot_address: [0; 20],
                    stake: 0,
                }],
            });
        }
        let mut tokens = vec![
            SpotStakeToken {
                name: "",
                deployer: None,
                disabled: None,
                disabled_at_secs: None
            };
            1393
        ];
        let pairs = &mut exchange.spot_meta.universe;
        for i in 0..read() {
            let k = read();
            let deployer = match read() {
                0 => None,
                id => Some(key(id)),
            };
            let name = ["ABC", "USDT0", "USDT", "USDT1"][read() as usize];
            let disabled = match read() {
                0 => Some(false),
                1 => Some(true),
                2 => None,
                _ => unreachable!(),
            };
            let date = [read() as u32, read() as u32, read() as u32];
            let disabled_at_secs = if date[0] == 0 {
                None
            } else {
                Some(ExchangeTime::from_words(date).unwrap())
            };
            tokens[k as usize] = SpotStakeToken {
                name,
                deployer,
                disabled,
                disabled_at_secs,
            };
            pairs.push(SpotPairMeta {
                base: Token(i),
                quote: Token(k),
            });
        }
        if let Some(pair) = pairs.first().copied() {
            pairs.push(SpotPairMeta {
                base: Token(pairs.len() as u64),
                ..pair
            });
        }
        if missing != 0 {
            pairs.push(SpotPairMeta {
                base: Token(pairs.len() as u64),
                quote: Token(1400),
            });
        }
        assert_eq!(fields.next(), None);
        let inputs = StakeInputs {
            now,
            chain,
            accounts: &accounts,
            volumes: &volumes,
            subaccounts: &children,
            tokens: &tokens,
            validators: &validators,
            outcome_deployers: &outcome_deployers,
        };
        print!(
            "{} {} ",
            exchange.hip3_stake_units(user, now, false),
            exchange.hip3_stake_units(user, now, true)
        );
        match exchange.check_stake_requirement(user, extra, &inputs) {
            Ok(StakeCheckOutcome::Ok {
                tag,
                total_required,
            }) => println!("{tag} {total_required}"),
            Ok(StakeCheckOutcome::Rejected {
                tag,
                total_required,
            }) => println!("{tag} {}", opt(total_required)),
            Err(MetaError::SpotTokenOutOfBounds {
                token: 1400,
                len: 1393,
            }) => println!("missing"),
            Err(other) => panic!("{other:?}"),
        }
    }
}
