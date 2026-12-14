#![forbid(unsafe_code)]

use exchange::{
    action_dispatch::{accounts::AccountState, schedule_cancel::Volumes},
    action_wire::user::Aqav2Role,
    aqav2::Aqav2Authorization,
    assets::Token,
    clock::ExchangeTime,
    orchestrator::Exchange,
    outcome::{OutcomeDeployerRecord, OutcomeDeployers},
    stake_requirement::{Chain, StakeCheckOutcome, StakeInputs, StakeRequirement, TAG_OK},
    Address,
};
use node115_staking::{link_staking_state::Link, SnapshotStore};
use std::{
    hint::black_box,
    io::{self, BufRead},
};

// Only the tag is interpreted here. Reserve space for the cold error copy.
#[repr(u16)]
pub enum Error {
    Opaque([u128; 6]) = 0,
    Overflow = 0xc5,
    Disallowed = 0x118,
    Cap = 0x119,
    Insufficient = 0x11a,
    Last = 0x1a1,
}

type Answer = Result<(), Error>;

struct Owner<'a> {
    exchange: &'a Exchange,
    inputs: &'a StakeInputs<'a>,
}

#[inline(never)]
fn check(owner: &Owner, user: Address, extra: Option<StakeRequirement>) -> Answer {
    let owner = black_box(owner); // Keep a single owner reference across the call.
    match owner
        .exchange
        .check_stake_requirement(user, extra, owner.inputs)
        .unwrap()
    {
        StakeCheckOutcome::Ok { .. } => Ok(()),
        StakeCheckOutcome::Rejected { tag, .. } => Err(match tag {
            0xc5 => Error::Overflow,
            0x118 => Error::Disallowed,
            0x119 => Error::Cap,
            0x11a => Error::Insufficient,
            _ => unreachable!(),
        }),
    }
}

#[inline(never)]
fn guard(owner: &Owner, address: &Address) -> Answer {
    if *address == Address::default() {
        return Ok(());
    }
    #[cfg(whole)]
    let user = *address;
    #[cfg(not(whole))]
    let user = {
        let mut user = Address::default();
        user[..16].copy_from_slice(&address[..16]);
        user[16..].copy_from_slice(&address[16..]);
        user
    };
    check(owner, user, None)?;
    Ok(())
}

fn main() {
    assert_eq!(std::mem::size_of::<Answer>(), 112);
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace().map(|s| s.parse::<u64>().unwrap());
        let mut read = || fields.next().unwrap();
        let user: Address = std::array::from_fn(|_| read().try_into().unwrap());
        let chain = [Chain::Local, Chain::Sandbox, Chain::Testnet, Chain::Mainnet][read() as usize];
        let mut exchange = Exchange::new();
        let mut accounts = AccountState::default();
        let other = [7; 20];
        accounts.staking_links.insert(
            user,
            Link {
                tag: 1,
                peer: other,
            },
        );
        accounts.staking.user_balances.insert(user, read());
        let member = read();
        let outcome = read();
        assert_eq!(fields.next(), None);
        if member != 0 {
            exchange.aqav2_roles.insert(
                if member == 1 { user } else { other },
                Aqav2Authorization {
                    token: Token(0),
                    role: Aqav2Role::Technical,
                },
            );
        }
        let mut deployers = OutcomeDeployers::Small(Default::default());
        if outcome != 0 {
            let mut record = OutcomeDeployerRecord([0; 0x50]);
            record.0[0x4c] = u8::from(outcome != 1);
            deployers.insert(if outcome == 3 { other } else { user }, record);
        }
        let inputs = StakeInputs {
            now: ExchangeTime::from_words([0xfd0016, 60, 0]).unwrap(),
            chain,
            accounts: &accounts,
            volumes: &Volumes::default(),
            subaccounts: &[],
            tokens: &[],
            validators: &SnapshotStore::default(),
            outcome_deployers: &deployers,
        };
        let owner = Owner {
            exchange: &exchange,
            inputs: &inputs,
        };
        // Keep the check's selector live even when the guard supplies None.
        let _ = black_box(check(
            &owner,
            user,
            black_box(Some(StakeRequirement::Hip3PerpDex)),
        ));
        let tag = match guard(&owner, &user) {
            Ok(()) => TAG_OK,
            Err(Error::Insufficient) => 0x11a,
            _ => unreachable!(),
        };
        assert_eq!(exchange.check_hip3_stake(user, &inputs), Ok(tag));
        println!("{tag}");
    }
}
