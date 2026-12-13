//! Offline code-generation roots. No exchange operation is implemented in this harness.
//! Keep callee signatures and target-family distinctions observable to LLVM.
#![allow(dead_code)]
#![deny(unsafe_code)]
#[path = "../../../src/action-dispatch/src/dispatch.rs"]
mod dispatch;
use dispatch::*;
use std::hint::black_box;
use std::time::Duration;

// 0xf0-byte carrier. The opaque payload may be mutated by external code,
// which prevents reusing the feature-query discriminant after the clock call.
type P = [std::cell::Cell<u64>; 29];
#[repr(u64)]
enum V {
    V0([u64; 29]),
    V1,
    V2,
    V3,
    V4,
    V5,
    V6,
    V7,
    V8,
    V9,
    V10,
    V11,
    V12,
    V13,
    V14,
    V15,
    V16,
    V17,
    V18,
    V19,
    V20,
    V21,
    V22,
    V23,
    V24,
    V25,
    V26,
    V27,
    V28,
    V29,
    V30,
    V31,
    V32,
    V33,
    V34,
    V35,
    V36,
    V37,
    V38,
    V39,
    V40,
    V41,
    V42,
    V43,
    V44,
    V45,
    V46,
    V47,
    V48,
    V49,
    V50,
    V51,
    V52,
    V53,
    V54,
    V55,
    V56,
    V57,
    V58,
    V59,
    V60,
    V61,
    V62,
    V63,
    V64,
    V65,
    V66,
    V67,
    V68,
    V69,
    V70,
    V71,
    V72,
    V73,
    V74,
    V75,
    V76,
    V77,
    V78,
    V79,
    V80,
    V81,
    V82,
    V83,
    V84,
    V85,
    V86,
    V87,
    V88,
    V89,
    V90,
    V91,
    V92,
    V93,
    V94,
    V95,
    V96,
    V97,
    V98,
    V99,
    V100,
    V101,
    V102,
    V103,
    V104,
    V105,
    V106,
    V107,
    V108,
    V109,
    V110,
    V111,
    V112,
    V113,
    V114,
    V115,
    V116,
    V117,
    V118,
    V119,
    V120,
    V121,
    V122,
    V123,
    V124,
    V125,
    V126,
    V127,
    V128,
    V129,
    V130,
    V131,
    V132,
    V133,
}
type Act = Action<P, V>;
type Multi = Nested<P, V>;
#[repr(C)]
struct State<const T: bool> {
    pre: [u8; 0x60],
    time: [u32; 3],
    pre2: [u8; 0xb9a - 0x6c],
    mode: u8,
    pre3: [u8; 5],
    b: [u8; 0xd88 - 0xba0],
    d: [u8; 0x3f08 - 0xd88],
    v: [u8; 0x42ad - 0x3f08],
    enabled: bool,
}
use slots::*;
#[repr(u8)]
enum Reply {
    Other([u128; 7]),
    Ok = 14,
    Err(Error) = 15,
}
type Check = Result<(), Error>;
const _: () = {
    assert!(size_of::<Act>() == 0xf0);
    assert!(size_of::<Reply>() == 128);
    assert!(size_of::<Check>() == 112);
    assert!(size_of::<Option<Duration>>() == 16);
};
impl Drop for Reply {
    fn drop(&mut self) {
        release(self)
    }
}
#[inline(never)]
fn release(r: &mut Reply) {
    if black_box(r as *mut Reply).is_null() {
        panic!()
    }
}
#[inline(never)]
fn clock(id: i32) -> Duration {
    if black_box(id) < 0 {
        panic!()
    }
    black_box(Duration::ZERO)
}
#[inline(never)]
fn elapsed(end: &Duration, start: &Duration) -> Result<Duration, Duration> {
    black_box((end, start));
    black_box(Ok(*end))
}
impl<const T: bool> Timing for State<T> {
    type Reply = Reply;
    #[inline(always)]
    fn feature(id: u32) -> bool {
        #[cfg(test)]
        {
            cases::feature(id)
        }
        #[cfg(not(test))]
        feature(id)
    }
    #[inline(always)]
    fn clock(id: i32) -> Duration {
        #[cfg(test)]
        {
            cases::read_clock(id)
        }
        #[cfg(not(test))]
        clock(id)
    }
    #[inline(always)]
    fn record(end: &Duration, start: &Duration) {
        #[cfg(test)]
        cases::record(end, start);
        #[cfg(not(test))]
        let _ = elapsed(end, start);
    }
}

#[cfg(test)]
mod cases;

macro_rules! outer {
    ($($i:literal $name:ident ($($arg:ident:$ty:ty),*)),+ $(,)?) => {
        impl Central<P,V> for State<false> {
            $(#[inline(never)]
            fn $name(&mut self, user: &Key, $($arg:$ty),*) -> Reply {
                black_box((self, user, $($arg),*));
                black_box(Reply::Other([$i; 7]))
            })+
        }
    }
}
outer! {
    0 noop(),
    1 approve_agent3(arg0: &P),
    2 batch_modify(arg0: &Rows<Modification>),
    3 cancel(arg0: &P),
    4 cancel_by_cloid(arg0: &P),
    5 claim_rewards(),
    6 create_sub_account(arg0: &P),
    7 create_vault(arg0: &P),
    8 evm_raw_tx(arg0: &P),
    9 force_increase_epoch(arg0: &P),
    10 liquidate(arg0: &P),
    11 link_staking_user(arg0: &P),
    12 modify(arg0: &Modification),
    13 net_child_vault_positions(arg0: &P),
    14 order(arg0: &Rows<OrderRow>),
    15 register_referrer(arg0: &P),
    16 register_validator(arg0: &P),
    17 cvalidator(arg0: &P),
    18 schedule_cancel(arg0: u64, arg1: u64),
    19 set_display_name(arg0: &P),
    20 vote_global(arg0: &V),
    21 validator_l1_vote(arg0: &P),
    22 validator_l1_stream(arg0: u64, arg1: u64),
    23 validator_l1_status(arg0: &P),
    24 validator_l1_update_reference_oracle(arg0: &P),
    25 set_global(arg0: &P),
    26 set_referrer(arg0: &P),
    27 spot_deploy(arg0: &P),
    28 spot_user(arg0: u32),
    29 spot_send(arg0: &P),
    30 sign_validator_set_update(arg0: &P),
    31 sub_account_modify(arg0: &P),
    32 sub_account_transfer(arg0: &P),
    33 sub_account_spot_transfer(arg0: &P),
    34 token_delegate(arg0: &P),
    35 twap_cancel(arg0: u64, arg1: u32),
    36 twap_order(arg0: &TwapRequest),
    37 update_isolated_margin(arg0: &P),
    38 top_up_strict_isolated_margin(arg0: &P),
    39 update_user_leverage(arg0: &P),
    40 usd_send(arg0: &P),
    41 validator_sign_withdrawal(arg0: &P),
    42 vault_distribute(arg0: &P),
    43 vault_modify(arg0: &[u8; 22]),
    44 vault_transfer(arg0: &P),
    45 vote_eth_deposit(arg0: &P),
    46 vote_eth_finalized_validator_set_update(arg0: &P),
    47 vote_eth_finalized_withdrawal(arg0: &P),
    48 withdraw3(arg0: &P),
    49 gov_propose(arg0: &P),
    50 gov_vote(arg0: &P),
    51 usd_class_transfer(arg0: &P),
    52 multi_sig(arg0: &Nested<P, V>),
    53 convert_to_multi_sig_user(arg0: &P),
    54 approve_builder_fee(arg0: &P),
    55 start_fee_trial(arg0: &P),
    56 system_bole(arg0: &P),
    57 system_spot_send(arg0: &P),
    58 deployer_send_to_evm_for_frozen_user(arg0: &P),
    59 system_usd_class_transfer(arg0: &P),
    60 csigner(arg0: &P),
    61 cwithdraw(arg0: u64),
    62 cdeposit(arg0: &[u64; 5]),
    63 cuser_modify(arg0: &P),
    64 reassess_fees(),
    65 evm_user_modify(arg0: u32),
    66 reserve_request_weight(arg0: &P),
    67 finalize_evm_contract(arg0: &P),
    68 hip3_deploy(arg0: &P),
    69 send_asset(arg0: &P),
    70 system_approve_builder_fee(arg0: &P),
    71 system_send_asset(arg0: &P),
    72 agent_enable_dex_abstraction(),
    73 user_dex_abstraction(arg0: &P),
    74 bole(arg0: &P),
    75 send_to_evm_with_data(arg0: &P),
    76 user_portfolio_margin(arg0: &P),
    77 user_set_abstraction(arg0: &P),
    78 agent_set_abstraction(arg0: u32),
    79 user_outcome(arg0: &P),
    80 gossip_priority_bid(arg0: &P),
    81 agent_send_asset(arg0: &P),
    82 hip3_liquidator_transfer(arg0: &P),
    83 l1_validator_vote_bridge_deposit(arg0: &P),
    84 authorize_aqav2_role(arg0: &P),
    85 staking_link_disable_trading_user(arg0: &P),
    86 vote_l1_hash(arg0: &P),
    87 vote_abci_digest(arg0: &P),
    88 activate_outcome_deployer(arg0: &P),
    89 trailing_stop_order(arg0: &P),
    90 outcome_deploy(arg0: &P),
    91 cdeposit2(arg0: &u64),
}
macro_rules! inner {
    ($($i:literal $name:ident ($ty:ty, $user:ty)),+ $(,)?) => {
        impl<const T:bool> Inner<P,V> for State<T> {
            type Error = Error;

            fn mode(&self) -> u8 { self.mode }
            fn send_enabled(&self) -> bool { self.enabled }
            fn mode_error() -> Error { Error::Mode }
            fn disabled() -> Error { Error::Disabled }
            fn amount_error(amount: u64) -> Error { Error::Amount(amount) }
            fn fold(result: Check) -> Reply {
                match result {
                    Ok(()) => Reply::Ok,
                    Err(e) => Reply::Err(e),
                }
            }

            $(#[inline(never)]
            fn $name(payload: $ty, mut user: $user, ctx: &mut Self) -> Reply {
                black_box((payload, &mut user, ctx, T));
                black_box(Reply::Other([$i; 7]))
            })+
            #[inline(never)]
            fn claim_rewards(&mut self, mut user: &Key) -> Check {
                black_box((self, &mut user, 5, T));
                black_box(Ok(()))
            }
            #[inline(always)]
            fn register_validator(&mut self, user: &Key, payload: &P) -> Check {
                slot16(&mut self.v[0], user, payload, self.mode)
            }
            #[inline(never)]
            fn cvalidator(&mut self, mut user: &Key, payload: &P) -> Check {
                black_box((self, &mut user, payload, 17, T));
                black_box(Ok(()))
            }
            #[inline(always)]
            fn validator_sign_withdrawal(&mut self, user: Key, payload: &P) -> Check {
                slot41(&mut self.b[0], self.mode, user, payload, &mut self.v[0])
            }
            #[inline(never)]
            fn vault_modify(&mut self, mut user: &Key, payload: [u8; 22]) -> Check {
                black_box((self, &mut user, payload, 43, T));
                black_box(Ok(()))
            }
            #[inline(never)]
            fn vote_eth_finalized_withdrawal(&mut self, mut user: Key, payload: &P) -> Check {
                black_box((self, &mut user, payload, 47, T));
                black_box(Ok(()))
            }
            #[inline(never)]
            fn cwithdraw(&mut self, mut user: &Key, payload: u64) -> Check {
                black_box((self, &mut user, payload, 61, T));
                #[cfg(test)]
                { cases::amount(payload) }
                #[cfg(not(test))]
                black_box(Ok(()))
            }
            #[inline(never)]
            fn cdeposit(&mut self, mut user: &Key, payload: u64) -> Check {
                black_box((self, &mut user, payload, 62, T));
                #[cfg(test)]
                { cases::amount(payload) }
                #[cfg(not(test))]
                black_box(Ok(()))
            }
            #[inline(always)]
            fn cuser_modify(&mut self, user: Key, payload: &P) {
                slot63(&mut self.d[0], self.time, self.mode, user, payload)
            }
            #[inline(never)]
            fn reassess_fees(&mut self, payload: &[u32; 3]) {
                #[cfg(test)]
                cases::literal(payload);
                black_box((self, payload, T));
            }
            #[inline(never)]
            fn system_send_asset(&mut self, mut user: &Key, payload: &P) -> Check {
                black_box((self, &mut user, payload, 71, T));
                black_box(Ok(()))
            }
            #[inline(never)]
            fn bole(&mut self, mut user: Key, payload: &P) -> Check {
                black_box((self, &mut user, payload, 74, T));
                black_box(Ok(()))
            }
            #[inline(never)]
            fn send_to_evm_with_data(&mut self, mut user: &Key, payload: &P) -> Check {
                black_box((self, &mut user, payload, 75, T));
                black_box(Ok(()))
            }
            #[inline(never)]
            fn agent_send_asset(&mut self, mut user: &Key, payload: &P) -> Check {
                black_box((self, &mut user, payload, 81, T));
                black_box(Ok(()))
            }
        }
    }
}
inner! {
    1 approve_agent3(&P, Key),
    2 batch_modify(&Rows<Modification>, Key),
    3 cancel(&P, Key),
    4 cancel_by_cloid(&P, Key),
    6 create_sub_account(&P, Key),
    7 create_vault(&P, Key),
    8 evm_raw_tx(&P, Key),
    9 force_increase_epoch(&P, &Key),
    10 liquidate(&P, &Key),
    11 link_staking_user(&P, &Key),
    12 modify(&Modification, Key),
    13 net_child_vault_positions(&P, Key),
    14 order(&Rows<OrderRow>, Key),
    15 register_referrer(&P, Key),
    18 schedule_cancel(&[u64; 2], Key),
    19 set_display_name(&P, Key),
    20 vote_global(&V, Key),
    21 validator_l1_vote(&P, Key),
    22 validator_l1_stream(&[u64; 3], &Key),
    23 validator_l1_status(&P, &Key),
    24 validator_l1_update_reference_oracle(&P, Key),
    25 set_global(&P, Key),
    26 set_referrer(&P, Key),
    27 spot_deploy(&P, Key),
    28 spot_user_byte(u32, &Key),
    28 spot_user(&u32, &Key),
    29 spot_send(&P, Key),
    30 sign_validator_set_update(&P, Key),
    31 sub_account_modify(&P, Key),
    32 sub_account_transfer(&P, &Key),
    33 sub_account_spot_transfer(&P, Key),
    34 token_delegate(&P, Key),
    35 twap_cancel(&(u64, u32), Key),
    36 twap_order(&TwapRequest, Key),
    37 update_isolated_margin(&P, &Key),
    38 top_up_strict_isolated_margin(&P, Key),
    39 update_user_leverage(&P, &Key),
    40 usd_send(&P, Key),
    42 vault_distribute(&P, Key),
    44 vault_transfer(&P, Key),
    45 vote_eth_deposit(&P, Key),
    46 vote_eth_finalized_validator_set_update(&P, Key),
    48 withdraw3(&P, Key),
    49 gov_propose(&P, &Key),
    50 gov_vote(&P, Key),
    51 usd_class_transfer(&P, Key),
    53 convert_to_multi_sig_user(&P, Key),
    54 approve_builder_fee(&P, Key),
    55 start_fee_trial(&P, Key),
    56 system_bole(&P, Key),
    57 system_spot_send(&P, Key),
    58 deployer_send_to_evm_for_frozen_user(&P, &Key),
    59 system_usd_class_transfer(&P, &Key),
    60 csigner(&P, &Key),
    65 evm_user_modify(&u32, Key),
    66 reserve_request_weight(&P, Key),
    67 finalize_evm_contract(&P, &Key),
    68 hip3_deploy(&P, Key),
    69 send_asset(&P, Key),
    70 system_approve_builder_fee(&P, Key),
    72 agent_enable_dex_abstraction(&Action<P, V>, Key),
    73 user_dex_abstraction(&P, &Key),
    76 user_portfolio_margin(&P, &Key),
    77 user_set_abstraction(&P, &Key),
    78 agent_set_abstraction(&u32, Key),
    79 user_outcome(&P, Key),
    80 gossip_priority_bid(&P, Key),
    82 hip3_liquidator_transfer(&P, Key),
    83 l1_validator_vote_bridge_deposit(&P, &Key),
    84 authorize_aqav2_role(&P, Key),
    85 staking_link_disable_trading_user(&P, &Key),
    86 vote_l1_hash(&P, &Key),
    87 vote_abci_digest(&P, &Key),
    88 activate_outcome_deployer(&P, Key),
    89 trailing_stop_order(&P, Key),
    90 outcome_deploy(&P, Key),
}
fn main() {
    black_box(<State<false> as Inner<P, V>>::reassess_fees as fn(&mut State<false>, &[u32; 3]));
    black_box(<State<true> as Inner<P, V>>::reassess_fees as fn(&mut State<true>, &[u32; 3]));
    black_box(roots as fn(&mut State<false>, &mut State<true>, &Key, &Multi, u8, u8));
}
#[inline(never)]
fn roots(c: &mut State<false>, t: &mut State<true>, u: &Key, m: &Multi, force: u8, id: u8) {
    black_box(central(c, u, &m.inner));
    black_box(direct as fn(&Multi, &Key, &mut State<false>) -> Reply);
    black_box(timed as fn(&mut State<true>, u8, u8, &Act, &Key) -> Reply);
    black_box(direct(m, u, c));
    black_box(timed(t, force, id, &m.inner, u));
    black_box(clock(black_box(0)));
}
