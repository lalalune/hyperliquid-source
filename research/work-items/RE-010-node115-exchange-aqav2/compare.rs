use exchange::{
    action_dispatch::{
        accounts::AccountState,
        schedule_cancel::{Volume, Volumes},
    },
    action_wire::user::Aqav2Role,
    aqav2::{Aqav2Authorization, Aqav2Outcome},
    assets::Token,
    clock::ExchangeTime,
    orchestrator::Exchange,
    outcome::OutcomeDeployers,
    stake_requirement::{Chain, SpotStakeToken, StakeCheckOutcome, StakeInputs},
};
use node115_staking::{link_staking_state::Link, SnapshotStore};
use std::io::{self, BufRead};

fn key(offset: i32) -> [u8; 20] {
    let mut bytes = [7; 20];
    bytes[18..].copy_from_slice(&u16::try_from(0x701 + offset).unwrap().to_be_bytes());
    bytes
}

fn role(n: u64) -> Aqav2Role {
    match n {
        0 => Aqav2Role::Technical,
        1 => Aqav2Role::Treasury,
        _ => unreachable!(),
    }
}

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let [c, size, token, r, before, after, duplicate, _head, balance, blocked, cost, _tree]: [u64;12] =
            line.split_whitespace().map(|s|s.parse().unwrap()).collect::<Vec<_>>().try_into().unwrap();
        let chain = [Chain::Local, Chain::Sandbox, Chain::Testnet, Chain::Mainnet][c as usize];
        let user = key(0);
        let mut exchange = Exchange::new();
        let ids = (-(before as i32)..=after as i32).filter(|&i| i != 0 || duplicate != 0);
        for (j, offset) in ids.enumerate() {
            exchange.aqav2_roles.insert(
                key(offset),
                Aqav2Authorization {
                    token: Token(0),
                    role: role(j as u64 % 2),
                },
            );
        }
        let mut accounts = AccountState::default();
        accounts.staking_links.insert(
            user,
            Link {
                tag: blocked as u8,
                peer: key(90),
            },
        );
        accounts.staking.user_balances.insert(user, balance);
        let mut volumes = Volumes::default();
        volumes.spot.insert(
            user,
            Volume {
                scaled: cost,
                raw: 0,
            },
        );
        let tokens = vec![
            SpotStakeToken {
                name: "ABC",
                deployer: None,
                disabled: None,
                disabled_at_secs: None
            };
            size as usize
        ];
        let inputs = StakeInputs {
            chain,
            now: ExchangeTime::from_words([0xfd0016, 60, 0]).unwrap(),
            accounts: &accounts,
            volumes: &volumes,
            subaccounts: &[],
            tokens: &tokens,
            validators: &SnapshotStore::default(),
            outcome_deployers: &OutcomeDeployers::Small(Default::default()),
        };
        let outcome = exchange
            .authorize_aqav2_role(user, Token(token), role(r), &inputs)
            .unwrap();
        let error = match outcome {
            Aqav2Outcome::Rejected(tag) => tag,
            Aqav2Outcome::Authorized => 0,
        };
        let amount = match exchange
            .check_stake_requirement(user, None, &inputs)
            .unwrap()
        {
            StakeCheckOutcome::Ok { total_required, .. }
            | StakeCheckOutcome::Rejected {
                total_required: Some(total_required),
                ..
            } => total_required,
            _ => unreachable!(),
        };
        let member = u8::from(amount > 0);
        print!("{} {error} {member}", outcome.action_tag());
        for (k, v) in exchange.aqav2_roles.iter() {
            print!(" ");
            for b in k {
                print!("{b:02x}");
            }
            print!("/{}/{}", v.token.0, u8::from(v.role == Aqav2Role::Treasury));
        }
        println!();
    }
}
