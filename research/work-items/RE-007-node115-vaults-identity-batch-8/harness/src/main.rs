#![forbid(unsafe_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

mod pin;
mod sub;

use std::collections::{BTreeSet, VecDeque};
use std::hint::black_box;
use sub::*;

#[inline(never)]
fn ser_sub(v: &SubAccount) -> Vec<u8> {
    serde_json::to_vec_pretty(v).unwrap()
}

#[inline(never)]
fn ser_own(v: &FollowerOwnership) -> Vec<u8> {
    serde_json::to_vec_pretty(v).unwrap()
}

#[inline(never)]
fn ser_vault(v: &Vault) -> Vec<u8> {
    serde_json::to_vec_pretty(v).unwrap()
}

fn main() {
    let n = black_box(1usize);
    let sa = SubAccount {
        name: n.to_string(),
        sub_account_user: User([1u8; 20]),
        master: User([2u8; 20]),
    };
    let own = FollowerOwnership { f: 1.5, b: n as u64 };
    let mut dq = VecDeque::new();
    dq.push_back((User([3u8; 20]), UserState { a: 1, b: 2 }));
    let mut cs = BTreeSet::new();
    cs.insert(User([4u8; 20]));
    let v = Vault {
        name: n.to_string(),
        description: "desc".to_string(),
        create_time: Time([1, 2, 3]),
        vault_user: User([5u8; 20]),
        leader: User([6u8; 20]),
        user_states: Map::Small(dq),
        leader_commission: 0.1,
        is_closed: false,
        lockup_duration: Secs(86400.0),
        allow_deposits: true,
        relationship: VaultRelationship::Parent(ParentData { child_addresses: cs }),
        always_close_on_withdraw: false,
        s: S::D,
    };
    let ps = pin::PinStrings {
        a: "a".into(), b: "b".into(), c: "c".into(), d: "d".into(),
        e: 1.0, f: 2.0, g: 3, h: 4, i: true, j: false,
        k: Secs(1.0), l: Secs(2.0), m: Secs(3.0), n: Secs(4.0),
    };
    black_box(ser_sub(&sa));
    black_box(ser_own(&own));
    black_box(ser_vault(&v));
    black_box(serde_json::to_vec_pretty(&PinSecs { x: Secs(1.0), y: Secs(2.0), z: Secs(3.0) }).unwrap());
    black_box(pin::pin_other(&ps, &Hash32([9u8; 32])));
}
