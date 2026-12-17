#![forbid(unsafe_code)]
#![allow(dead_code)]

//! Clean-room node #115 `abci` MessagePack struct-field serializers (Wave 1, Refs #3923).
//!
//! Independently authored safe Rust 1.95.0 reconstruction of the 4 `rmp_serde` named/compact
//! field-serializer shapes instantiated across 103 previously uncompared first-party `abci`
//! `.eh_frame` `.text` FDEs (`+9,552 B`, 0 non-relocation diffs, zero external crates).

use std::hint::black_box;

#[repr(C)]
pub struct SerState {
    pub pad: [u8; 11],
    pub named: bool,
}

#[repr(u64)]
pub enum WriteErr {
    InvalidMarkerWrite(u64) = 0,
    InvalidDataWrite(u64) = 1,
}

pub enum RmpSerdeErr {
    InvalidValueWrite(WriteErr),
    UnknownLength,
    DepthLimitExceeded,
    ExtraUnit,
    Syntax(String),
}

#[inline(never)]
fn write_str_stub(ser: &mut SerState, s: &str) -> Result<(), WriteErr> {
    black_box((ser, s));
    black_box(Ok(()))
}

#[inline(never)]
fn ser_val_first(val: &u64, ser: &mut SerState) -> Result<(), RmpSerdeErr> {
    black_box((val, ser));
    black_box(Ok(()))
}

#[inline(never)]
fn ser_ser_first(ser: &mut SerState, val: &u64) -> Result<(), RmpSerdeErr> {
    black_box((ser, val));
    black_box(Ok(()))
}

#[inline(never)]
fn field_86_val_first(ser: &mut SerState, key: &str, val: &u64) -> Result<(), RmpSerdeErr> {
    if ser.named {
        write_str_stub(ser, key).map_err(RmpSerdeErr::InvalidValueWrite)?;
    }
    ser_val_first(val, ser)
}

#[inline(never)]
fn field_86_ser_first(ser: &mut SerState, key: &str, val: &u64) -> Result<(), RmpSerdeErr> {
    if ser.named {
        write_str_stub(ser, key).map_err(RmpSerdeErr::InvalidValueWrite)?;
    }
    ser_ser_first(ser, val)
}

macro_rules! def_field_92 {
    ($( ($fn_name:ident, $key:literal) ),+ $(,)?) => {
        $(
            #[inline(never)]
            fn $fn_name(ser: &mut SerState, val: &u64) -> Result<(), RmpSerdeErr> {
                if ser.named {
                    write_str_stub(ser, $key).map_err(RmpSerdeErr::InvalidValueWrite)?;
                }
                ser_val_first(val, ser)
            }
        )+
    };
}

macro_rules! def_field_96 {
    ($( ($fn_name:ident, $key:literal) ),+ $(,)?) => {
        $(
            #[inline(never)]
            fn $fn_name(ser: &mut SerState, val: &u64) -> Result<(), RmpSerdeErr> {
                if ser.named {
                    write_str_stub(ser, $key).map_err(RmpSerdeErr::InvalidValueWrite)?;
                }
                ser_ser_first(ser, val)
            }
        )+
    };
}

def_field_92!(
    (f92_action_delayer, "action_delayer"),
    (f92_advt, "advt"),
    (f92_b, "b"),
    (f92_blp, "blp"),
    (f92_bog, "bog"),
    (f92_bridge2, "bridge2"),
    (f92_ctr, "ctr"),
    (f92_default_hip3_limits, "default_hip3_limits"),
    (f92_delegations, "delegations"),
    (f92_eec, "eec"),
    (f92_funding_err_dur_guard, "funding_err_dur_guard"),
    (f92_hyper_evm, "hyper_evm"),
    (f92_hyperliquidity, "hyperliquidity"),
    (f92_jailed_signers, "jailed_signers"),
    (f92_jvt, "jvt"),
    (f92_lhvt, "lhvt"),
    (f92_msc, "msc"),
    (f92_multi_sig_tracker, "multi_sig_tracker"),
    (f92_outr, "outr"),
    (f92_pending_withdrawals, "pending_withdrawals"),
    (f92_pmr, "pmr"),
    (f92_pvs, "pvs"),
    (f92_r, "r"),
    (f92_reserve_accumulators, "reserve_accumulators"),
    (f92_soh, "soh"),
    (f92_spot_twap_tracker, "spot_twap_tracker"),
    (f92_staking, "staking"),
    (f92_staking_link_tracker, "staking_link_tracker"),
    (f92_sub_account_tracker, "sub_account_tracker"),
    (f92_tem, "tem"),
    (f92_ub, "ub"),
    (f92_uobc, "uobc"),
    (f92_validator_l1_stream_tracker, "validator_l1_stream_tracker"),
    (f92_validator_l1_vote_tracker, "validator_l1_vote_tracker"),
    (f92_vtg, "vtg"),
);

def_field_96!(
    (f96_allowed_validators, "allowed_validators"),
    (f96_disabled_core_writer_actions, "disabled_core_writer_actions"),
    (f96_disabled_node_ips, "disabled_node_ips"),
    (f96_disabled_precompiles, "disabled_precompiles"),
    (f96_disabled_validators, "disabled_validators"),
    (f96_dtl, "dtl"),
    (f96_l1_to_evm_erc20_queue, "l1_to_evm_erc20_queue"),
    (f96_l1_to_evm_native_token_queue, "l1_to_evm_native_token_queue"),
    (f96_otq, "otq"),
    (f96_ots, "ots"),
    (f96_qts, "qts"),
    (f96_qus, "qus"),
    (f96_spot_dusting_opted_out_users, "spot_dusting_opted_out_users"),
    (f96_tto, "tto"),
    (f96_uac, "uac"),
    (f96_utd, "utd"),
);

pub fn force_all(ser: &mut SerState, key: &str, val: &u64) {
    let _ = black_box(field_86_val_first(ser, key, val));
    let _ = black_box(field_86_ser_first(ser, key, val));
    let _ = black_box(f92_action_delayer(ser, val));
    let _ = black_box(f92_advt(ser, val));
    let _ = black_box(f92_b(ser, val));
    let _ = black_box(f92_blp(ser, val));
    let _ = black_box(f92_bog(ser, val));
    let _ = black_box(f92_bridge2(ser, val));
    let _ = black_box(f92_ctr(ser, val));
    let _ = black_box(f92_default_hip3_limits(ser, val));
    let _ = black_box(f92_delegations(ser, val));
    let _ = black_box(f92_eec(ser, val));
    let _ = black_box(f92_funding_err_dur_guard(ser, val));
    let _ = black_box(f92_hyper_evm(ser, val));
    let _ = black_box(f92_hyperliquidity(ser, val));
    let _ = black_box(f92_jailed_signers(ser, val));
    let _ = black_box(f92_jvt(ser, val));
    let _ = black_box(f92_lhvt(ser, val));
    let _ = black_box(f92_msc(ser, val));
    let _ = black_box(f92_multi_sig_tracker(ser, val));
    let _ = black_box(f92_outr(ser, val));
    let _ = black_box(f92_pending_withdrawals(ser, val));
    let _ = black_box(f92_pmr(ser, val));
    let _ = black_box(f92_pvs(ser, val));
    let _ = black_box(f92_r(ser, val));
    let _ = black_box(f92_reserve_accumulators(ser, val));
    let _ = black_box(f92_soh(ser, val));
    let _ = black_box(f92_spot_twap_tracker(ser, val));
    let _ = black_box(f92_staking(ser, val));
    let _ = black_box(f92_staking_link_tracker(ser, val));
    let _ = black_box(f92_sub_account_tracker(ser, val));
    let _ = black_box(f92_tem(ser, val));
    let _ = black_box(f92_ub(ser, val));
    let _ = black_box(f92_uobc(ser, val));
    let _ = black_box(f92_validator_l1_stream_tracker(ser, val));
    let _ = black_box(f92_validator_l1_vote_tracker(ser, val));
    let _ = black_box(f92_vtg(ser, val));
    let _ = black_box(f96_allowed_validators(ser, val));
    let _ = black_box(f96_disabled_core_writer_actions(ser, val));
    let _ = black_box(f96_disabled_node_ips(ser, val));
    let _ = black_box(f96_disabled_precompiles(ser, val));
    let _ = black_box(f96_disabled_validators(ser, val));
    let _ = black_box(f96_dtl(ser, val));
    let _ = black_box(f96_l1_to_evm_erc20_queue(ser, val));
    let _ = black_box(f96_l1_to_evm_native_token_queue(ser, val));
    let _ = black_box(f96_otq(ser, val));
    let _ = black_box(f96_ots(ser, val));
    let _ = black_box(f96_qts(ser, val));
    let _ = black_box(f96_qus(ser, val));
    let _ = black_box(f96_spot_dusting_opted_out_users(ser, val));
    let _ = black_box(f96_tto(ser, val));
    let _ = black_box(f96_uac(ser, val));
    let _ = black_box(f96_utd(ser, val));
}
