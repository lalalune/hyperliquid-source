use exchange::action_dispatch::{
    accounts::AccountState,
    schedule_cancel::{Volume, Volumes},
};
use exchange::stake_requirement::{
    check_stake_requirement, Chain, StakeCheckOutcome, StakeRequirement, UserStakeSnapshot,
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
        assert_eq!(fields.next(), None);
        let s = UserStakeSnapshot::<u64> {
            user,
            ..Default::default()
        }
        .with_account_state(&accounts, &volumes, &children);
        let (tag, total) = match check_stake_requirement(chain, &s, extra) {
            StakeCheckOutcome::Ok {
                tag,
                total_required,
            } => (tag, Some(total_required)),
            StakeCheckOutcome::Rejected {
                tag,
                total_required,
            } => (tag, total_required),
        };
        let mut out = vec![tag.to_string(), opt(total), opt(s.active_stake)];
        for (&address, &scaled) in std::iter::once(&user)
            .chain(&children)
            .zip(&s.account_and_sub_account_values)
        {
            out.push(scaled.to_string());
            out.push(volumes.aggregate(address).raw.to_string());
        }
        assert_eq!(s.account_and_sub_account_values.len(), children.len() + 1);
        println!("{}", out.join(" "));
    }
}
