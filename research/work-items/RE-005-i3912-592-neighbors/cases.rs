// SPDX-License-Identifier: MIT
//! Tests link only to synthetic callback implementations in this module.
use super::*;
use std::{
    cell::RefCell,
    collections::{BTreeMap, VecDeque},
};
#[path = "../../../src/node115-abci/src/actions/prepare.rs"]
mod worker;

const KEY: Address = Address([1; 20]);
const OWNER: User = User(Address([2; 20]));
const NAMED: User = User(Address([3; 20]));
const OTHER: User = User(Address([4; 20]));

#[derive(Default)]
struct Script {
    recording: bool,
    reject_first: bool,
    has_agent: bool,
    forbidden: bool,
    missing_groups: bool,
    group_error: bool,
    groups: Vec<u64>,
    leader: Option<User>,
    owner: Option<User>,
    bad_index: bool,
    log: Vec<&'static str>,
}
thread_local! {static SCRIPT:RefCell<Script> = RefCell::new(Script::default());}
fn state<const N: usize>(chain: Chain) -> State<N> {
    SCRIPT.with_borrow_mut(|s| {
        *s = Script {
            recording: N != 0,
            ..Script::default()
        }
    });
    State {
        extra: std::array::from_fn(|_| std::cell::Cell::new(0)),
        pre: [0; 0xb9a],
        chain,
        pre_agent: [0; 0x3b80 - 0xb9b],
        agents: Lookup::default(),
        pre_owners: [0; 0x3c58 - 0x3bc8],
        owners: Lookup::default(),
        sub: SubIndex::default(),
        pre_tracker: [0; 0x4018 - 0x3ce8],
        tracker: L1Map::default(),
    }
}
fn log() -> Vec<&'static str> {
    SCRIPT.with_borrow_mut(|s| std::mem::take(&mut s.log))
}
fn envelope(action: Action, named: Option<User>) -> Envelope {
    Envelope {
        expires: Some(19),
        action,
        nonce: 17,
        named,
    }
}
fn prepared(detail: Kind) -> Result<Prepared, Error> {
    Ok(Prepared {
        detail,
        owner: OWNER,
        key: KEY,
    })
}
fn start(recording: bool, kind: &'static str, key: Address) -> First {
    SCRIPT.with_borrow_mut(|s| {
        assert_eq!(s.recording, recording);
        assert_eq!(key, KEY);
        s.log.push(kind);
        if s.reject_first {
            Err(Error::Invalid)
        } else {
            Ok(OWNER)
        }
    })
}
fn resolve_result(recording: bool) -> Option<User> {
    SCRIPT.with_borrow_mut(|s| {
        assert_eq!(s.recording, recording);
        s.log.push("resolve");
        s.leader
    })
}
fn group_result(recording: bool) -> Groups {
    SCRIPT.with_borrow_mut(|s| {
        assert_eq!(s.recording, recording);
        s.log.push("groups");
        if s.group_error {
            Err(Error::Nested(vec![Error::Forbidden]))
        } else if s.missing_groups {
            Ok(None)
        } else {
            Ok(Some(s.groups.iter().copied().collect()))
        }
    })
}

macro_rules! callbacks {
    ($multi:ident,$first:ident,$resolve:ident,$groups:ident,$recording:expr) => {
        pub(super) unsafe fn $multi(
            _: &Nested,
            _: *const (),
            named: Option<User>,
            nonce: u64,
            expires: Option<u64>,
            key: Address,
        ) -> First {
            assert_eq!((named, nonce, expires), (None, 17, Some(19)));
            start($recording, "multi", key)
        }
        pub(super) unsafe fn $first(_: &Action, key: Address, _: *const ()) -> First {
            start($recording, "first", key)
        }
        pub(super) unsafe fn $resolve(_: *const (), _: &User) -> Option<User> {
            resolve_result($recording)
        }
        pub(super) unsafe fn $groups(_: &Action, _: *const ()) -> Groups {
            group_result($recording)
        }
    };
}
callbacks!(multi_timed, first_timed, resolve_timed, group_timed, false);
callbacks!(
    multi_recording,
    first_recording,
    resolve_recording,
    group_recording,
    true
);

pub(super) unsafe fn get_agent<'a>(_: &'a Lookup, key: &Address) -> Option<&'a Address> {
    assert_eq!(*key, KEY);
    SCRIPT.with_borrow_mut(|s| {
        s.log.push("agent");
        s.has_agent.then_some(&KEY)
    })
}
pub(super) unsafe fn lookup_row(
    d: &VecDeque<(User, [u64; 4])>,
    user: &User,
) -> Result<usize, usize> {
    SCRIPT.with_borrow_mut(|s| {
        s.log.push("deque");
        if s.bad_index {
            Ok(d.len())
        } else {
            d.binary_search_by_key(user, |(name, _)| *name)
        }
    })
}
pub(super) unsafe fn scan_outer(_: *const (), account: &User) -> bool {
    assert_eq!(*account, OWNER);
    SCRIPT.with_borrow_mut(|s| {
        s.log.push("scan");
        s.forbidden
    })
}
// These representative classes are separately bound to the #115 table by check.py.
pub(super) unsafe fn classify(a: &Action) -> Class {
    SCRIPT.with_borrow_mut(|s| s.log.push("class"));
    match a {
        Action::Noop => Class::Trading,
        Action::CreateVault
        | Action::NetChildVaultPositions
        | Action::VaultModify
        | Action::VaultTransfer => Class::Vault,
        Action::ClaimRewards => Class::Other,
        _ => panic!("unmodeled synthetic input"),
    }
}
pub(super) unsafe fn lookup_token_outer(a: u64, b: u64, user: &User) -> usize {
    assert_eq!((a, b, *user), (11, 17, NAMED));
    SCRIPT.with_borrow_mut(|s| s.log.push("token"));
    29
}
pub(super) unsafe fn lookup_index_outer(
    index: &SubIndex,
    token: usize,
    user: &User,
) -> Option<usize> {
    assert_eq!((token, *user), (29, NAMED));
    SCRIPT.with_borrow_mut(|s| s.log.push("find"));
    index.rows.iter().position(|r| r.name == *user)
}
pub(super) unsafe fn sub_owner(_: &Lookup, key: Address) -> Option<User> {
    assert_eq!(key, NAMED.0);
    SCRIPT.with_borrow_mut(|s| {
        s.log.push("owner");
        s.owner
    })
}
fn row(name: User) -> SubRow {
    SubRow {
        handle: 0,
        name,
        value: KEY,
    }
}

type Check<const N: usize> = fn(&Envelope, &State<N>, Address) -> Result<Prepared, Error>;
fn prior<const N: usize>(check: Check<N>) {
    let s = state::<N>(Chain::Mainnet);
    let env = envelope(Action::Noop, None);
    for prior in [Some(Error::NeedsAgent), None] {
        let skip = prior.is_some();
        let out = worker::CheckedAction::prepare(9, &env, prior, |a| check(a, &s, KEY).err());
        assert_eq!(out.status.index, 9);
        assert!(std::ptr::eq(out.action, &env));
        if skip {
            assert_eq!(out.status.error, Some(Error::NeedsAgent));
            assert!(log().is_empty());
        } else {
            assert_eq!(out.status.error, None);
            assert_eq!(log(), ["first", "deque", "scan"]);
        }
    }
}
fn admission<const N: usize>(check: Check<N>) {
    let mut s = state::<N>(Chain::Mainnet);
    let env = envelope(Action::Noop, None);
    let inner = envelope(
        Action::MultiSig(Nested([0; 3], Box::new(Action::Noop))),
        None,
    );
    SCRIPT.with_borrow_mut(|s| s.reject_first = true);
    assert_eq!(check(&env, &s, KEY), Err(Error::Invalid));
    assert_eq!(log(), ["first"]);
    assert_eq!(check(&inner, &s, KEY), Err(Error::Invalid));
    assert_eq!(log(), ["multi"]);
    SCRIPT.with_borrow_mut(|s| s.reject_first = false);
    s.tracker = L1Map::Small(VecDeque::from([(OWNER, [0; 4])]));
    assert_eq!(check(&env, &s, KEY), Err(Error::NeedsAgent));
    assert_eq!(log(), ["first", "deque", "agent"]);
    assert_eq!(check(&inner, &s, KEY), prepared(Kind::Normal(OWNER)));
    assert_eq!(log(), ["multi", "scan"]);
    SCRIPT.with_borrow_mut(|s| s.bad_index = true);
    assert_eq!(check(&env, &s, KEY), prepared(Kind::Normal(OWNER)));
    assert_eq!(log(), ["first", "deque", "scan"]);
    s.tracker = L1Map::Large(BTreeMap::from([(OTHER, [0; 4]), (OWNER, [0; 4])]));
    assert_eq!(check(&env, &s, KEY), Err(Error::NeedsAgent));
    assert_eq!(log(), ["first", "agent"]);
    SCRIPT.with_borrow_mut(|s| {
        s.has_agent = true;
        s.forbidden = true
    });
    assert_eq!(check(&env, &s, KEY), Err(Error::Forbidden));
    assert_eq!(log(), ["first", "agent", "scan"]);
}
fn chain<const N: usize>(check: Check<N>) {
    for chain in [Chain::A, Chain::B, Chain::Testnet, Chain::Mainnet] {
        let s = state::<N>(chain);
        SCRIPT.with_borrow_mut(|s| s.group_error = true);
        assert_eq!(
            check(&envelope(Action::Noop, None), &s, KEY),
            prepared(Kind::Normal(OWNER))
        );
        if matches!(chain, Chain::Mainnet) {
            assert_eq!(log(), ["first", "deque", "scan"])
        } else {
            assert_eq!(log(), ["first", "deque", "scan", "groups", "class"])
        }
        assert_eq!(
            check(&envelope(Action::ClaimRewards, Some(NAMED)), &s, KEY),
            Err(Error::Invalid)
        );
        assert!(!log().contains(&"resolve"));
    }
}
fn vault<const N: usize>(check: Check<N>) {
    let s = state::<N>(Chain::Mainnet);
    let env = envelope(Action::Noop, Some(NAMED));
    SCRIPT.with_borrow_mut(|s| {
        s.leader = Some(OWNER);
        s.missing_groups = true
    });
    assert_eq!(check(&env, &s, KEY), Err(Error::Invalid));
    SCRIPT.with_borrow_mut(|s| {
        s.missing_groups = false;
        s.group_error = true
    });
    assert_eq!(
        check(&env, &s, KEY),
        Err(Error::Nested(vec![Error::Forbidden]))
    );
    SCRIPT.with_borrow_mut(|s| s.group_error = false);
    for items in [
        vec![],
        vec![0],
        vec![0, 0],
        vec![1],
        vec![0, 1],
        vec![u64::MAX],
    ] {
        let valid = items.iter().all(|&n| n == 0);
        SCRIPT.with_borrow_mut(|s| s.groups = items);
        assert_eq!(
            check(&env, &s, KEY),
            if valid {
                prepared(Kind::Vault(NAMED))
            } else {
                Err(Error::Invalid)
            }
        );
    }
    SCRIPT.with_borrow_mut(|s| {
        s.groups.clear();
        s.leader = Some(OTHER)
    });
    assert_eq!(check(&env, &s, KEY), Err(Error::NotLeader(OWNER, NAMED)));
    assert!(!log().contains(&"owner"));
}
fn protected<const N: usize>(check: Check<N>) {
    for (chain, address) in [(Chain::Testnet, HLP_TESTNET), (Chain::Mainnet, HLP_MAINNET)] {
        let s = state::<N>(chain);
        SCRIPT.with_borrow_mut(|s| s.leader = Some(OWNER));
        let named = User(Address(address));
        for action in [
            Action::CreateVault,
            Action::NetChildVaultPositions,
            Action::VaultTransfer,
        ] {
            assert_eq!(
                check(&envelope(action, Some(named)), &s, KEY),
                prepared(Kind::Vault(named))
            );
        }
        for action in [Action::Noop, Action::VaultModify] {
            assert_eq!(
                check(&envelope(action, Some(named)), &s, KEY),
                Err(Error::Invalid)
            );
        }
        let mut altered = named;
        altered.0.0[19] ^= 1;
        assert_eq!(
            check(&envelope(Action::Noop, Some(altered)), &s, KEY),
            prepared(Kind::Vault(altered))
        );
    }
}
fn sub<const N: usize>(check: Check<N>) {
    let mut s = state::<N>(Chain::Mainnet);
    let env = envelope(Action::Noop, Some(NAMED));
    assert_eq!(check(&env, &s, KEY), Err(Error::Unknown(NAMED)));
    s.sub.rows.push(row(OTHER));
    assert_eq!(check(&env, &s, KEY), Err(Error::Unknown(NAMED)));
    s.sub.rows[0] = row(NAMED);
    assert_eq!(check(&env, &s, KEY), Err(Error::Owner(OWNER, NAMED)));
    assert!(!log().contains(&"token"));
    SCRIPT.with_borrow_mut(|s| s.owner = Some(OTHER));
    assert_eq!(check(&env, &s, KEY), Err(Error::Owner(OWNER, NAMED)));
    SCRIPT.with_borrow_mut(|s| s.owner = Some(OWNER));
    assert_eq!(check(&env, &s, KEY), prepared(Kind::Normal(NAMED)));
    assert_eq!(
        check(&envelope(Action::CreateVault, Some(NAMED)), &s, KEY),
        Err(Error::Vault)
    );
    s.sub.meta = [11, 17];
    s.sub.rows.push(row(OTHER));
    log();
    assert_eq!(check(&env, &s, KEY), prepared(Kind::Normal(NAMED)));
    assert_eq!(
        log(),
        [
            "first", "deque", "scan", "class", "resolve", "token", "find", "owner", "class"
        ]
    );
    s.sub.rows[0] = row(OWNER);
    assert_eq!(check(&env, &s, KEY), Err(Error::Unknown(NAMED)));
    assert!(!log().contains(&"owner"));
}
macro_rules! both {
    ($($name:ident => $case:ident),*)=>{
        $(#[test] fn $name(){$case(timed);$case(recording);})*
    };
}
both!(previous_error_skips_check=>prior,tracker_and_early_exits=>admission,
    nonmainnet_probe_discards_error=>chain,groups_and_leader=>vault,
    protected_addresses=>protected,subaccount_sizes_and_owner=>sub);
