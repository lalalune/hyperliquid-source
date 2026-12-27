#![forbid(unsafe_code)]
#![allow(dead_code)]

use deps_l1::*;
use std::collections::BTreeMap;
use std::hint::black_box;

#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;

#[repr(C)]
pub struct Context {
    pub first: u64,
    pub rest: [u64; 3],
    pub second: u64,
}

#[repr(C)]
pub struct Base {
    pub context: Option<Context>,
    pub p0: [u8; 0x30],
    pub now: Time,
    pub p1: [u8; 0x80 - 0x6c],
    pub spot: SpotClearinghouse,
    pub p2: [u8; 0x318 - 0xc0],
    pub px_map: L1Map<u64, u64>,
    pub p3: [u8; 0x670 - 0x338],
    pub bole: BolePool,
    pub p6: [u8; 0x7c0 - 0x718],
}

pub struct State<A> {
    pub base: Base,
    pub pad: [u8; 0x3da],
    pub chain: u8,
    pub aux: A,
}

#[repr(C)]
pub struct Plan {
    pub update: Update,
    pub amount: u64,
    pub pays: bool,
}

/// Stand-in for PLT32 callee 0x3bfa910.
#[inline(never)]
pub fn apply_delta(
    spot: &mut SpotClearinghouse,
    user: User,
    token: u64,
    is_debit: bool,
    amount: u64,
    px: u64,
) {
    if black_box(false) {
        panic!();
    }
    black_box(&user);
    black_box((spot as *mut _, token, is_debit, amount, px));
}

/// Stand-in for PLT32 callee 0x421dc00.
#[inline(never)]
pub fn l1_tx_hash(chain: u8, height: u64, tx_idx: u64, sub_idx: u64) -> Hash {
    if black_box(false) {
        panic!();
    }
    black_box((chain, height, tx_idx, sub_idx));
    black_box([0u8; 32])
}

#[inline(never)]
pub fn drop_plan(p: Plan) {
    black_box(p);
}

fn tx_hash(context: &Option<Context>, chain: u8) -> Hash {
    match context {
        Some(c) => l1_tx_hash(chain, c.second, c.first, 0),
        None => [0u8; 32],
    }
}

#[inline(never)]
pub fn apply<A: AuxLog>(
    state: &mut State<A>,
    user: User,
    token: u64,
    op: Op,
    plan: Plan,
    report: bool,
) {
    let amount = plan.amount;
    let pays = plan.pays;
    let px = if token == 0 {
        0
    } else {
        let k = token;
        match state.base.px_map.get(&k) {
            Some(&p) => p,
            None => state.base.spot.meta.usdc_wei_per_base_sz(token),
        }
    };
    if pays {
        if !state.base.spot.try_add_hold(user, token, amount) {
            return;
        }
        apply_delta(&mut state.base.spot, user, token, true, amount, px);
    } else {
        apply_delta(&mut state.base.spot, user, token, false, amount, px);
    }

    let old_user_state = state.base.bole.apply_update(plan.update);

    let _ = old_user_state.as_ref().and_then(|u| u.balance(token));
    let _ = state
        .base
        .bole
        .reserves
        .get(token)
        .map(|r| r.yearly_borrow_rate_f64());

    if !report {
        return;
    }

    let prev = old_user_state.map_or(0, |s| s.basis_leg_match(token, op.leg()));
    let cur = state
        .base
        .bole
        .users
        .get(user)
        .basis_leg_match(token, op.leg());
    let delta = prev.abs_diff(cur);
    let interest = amount.saturating_sub(delta);

    state.aux.record_ledger_event(
        vec![user],
        state.base.now,
        tx_hash(&state.base.context, state.chain),
        Event::V24 {
            token: token_display_name(token, &state.base.spot.meta),
            op,
            amount: state.base.spot.meta.wei_to_float(token, amount),
            interest: state.base.spot.meta.wei_to_float(token, interest),
        },
    );
}

fn main() {
    black_box(apply::<AuxNoop> as fn(&mut State<AuxNoop>, User, u64, Op, Plan, bool));
    black_box(apply::<AuxRecording> as fn(&mut State<AuxRecording>, User, u64, Op, Plan, bool));
    black_box(drop_plan as fn(Plan));
    black_box(
        tree_keep::keep_search_trees
            as fn(
                &mut BTreeMap<u64, Balance>,
                &mut BTreeMap<u64, Reserve>,
                u64,
            ) -> (Option<u64>, Option<u64>),
    );
    black_box(l1_tx_hash(
        black_box(1),
        black_box(2),
        black_box(3),
        black_box(4),
    ));
    type B = BTreeMap<u64, Balance>;
    black_box((|m: B| m.into_iter().map(|(k, _)| k).sum::<u64>()) as fn(B) -> u64);
    black_box(
        (|m: B| {
            m.into_iter()
                .map(|(_, v)| v.0[0][0])
                .fold(0, u64::wrapping_add)
        }) as fn(B) -> u64,
    );
}
