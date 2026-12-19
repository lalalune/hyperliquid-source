#![forbid(unsafe_code)]
#![allow(dead_code, non_camel_case_types)]
use serde::ser::SerializeStruct;
use std::io::BufWriter;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

#[repr(transparent)]
#[derive(Debug)]
struct K1(u8);
impl serde::Serialize for K1 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u64(self.0 as u64)
    }
}
#[repr(transparent)]
#[derive(Debug)]
struct K2(u8);
impl serde::Serialize for K2 {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if core::hint::black_box(self.0) == 255 {
            return Err(serde::ser::Error::custom("e"));
        }
        s.serialize_u64(self.0 as u64)
    }
}
#[repr(transparent)]
#[derive(Debug)]
struct K2S(u8);
#[inline(never)]
fn k2s_helper<S: serde::Serializer>(s: S, v: &K2S) -> Result<S::Ok, S::Error> {
    if core::hint::black_box(v.0) == 255 {
        return Err(serde::ser::Error::custom("e"));
    }
    s.serialize_u64(v.0 as u64)
}
impl serde::Serialize for K2S {
    #[inline(always)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        k2s_helper(s, self)
    }
}
#[repr(transparent)]
#[derive(Debug)]
struct K3(u8);
#[inline(never)]
fn k3_serialize_field<S: serde::ser::SerializeStruct>(st: &mut S, v: &K3) -> Result<(), S::Error> {
    if core::hint::black_box((v as *const K3) as usize) == 0 {
        return Ok(());
    }
    st.serialize_field("k3", &v.0)
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam50 {
    f0: K2,
    _p0: [u8; 5903],
    f8: K3,
    _p1: [u8; 487],
    f10: K3,
    _p2: [u8; 863],
    f13: K1,
    _p3: [u8; 15],
    f26: K3,
    _p4: [u8; 15],
    f31: K3,
    _p5: [u8; 9943],
    f37: K1,
    _p6: [u8; 15],
    f48: K3,
    _p7: [u8; 63],
    f51: K3,
    _p8: [u8; 39],
    f53: K3,
    _p9: [u8; 175],
    f58: K3,
    _p10: [u8; 247],
    f28: K1,
    _p11: [u8; 63],
    f29: K1,
    _p12: [u8; 63],
    f30: K1,
    _p13: [u8; 63],
    f1: K2S,
    _p14: [u8; 23],
    f2: K2S,
    _p15: [u8; 23],
    f3: K2,
    _p16: [u8; 359],
    f6: K3,
    _p17: [u8; 143],
    f18: K3,
    _p18: [u8; 87],
    f32: K3,
    _p19: [u8; 55],
    f52: K3,
    _p20: [u8; 31],
    f56: K3,
    _p21: [u8; 183],
    f57: K3,
    _p22: [u8; 183],
    f9: K3,
    _p23: [u8; 127],
    f19: K3,
    _p24: [u8; 31],
    f21: K3,
    _p25: [u8; 31],
    f22: K3,
    _p26: [u8; 47],
    f34: K3,
    _p27: [u8; 31],
    f35: K3,
    _p28: [u8; 31],
    f36: K3,
    _p29: [u8; 31],
    f39: K3,
    _p30: [u8; 71],
    f40: K3,
    _p31: [u8; 31],
    f41: K3,
    _p32: [u8; 119],
    f49: K1,
    _p33: [u8; 31],
    f4: K1,
    _p34: [u8; 15],
    f5: K1,
    _p35: [u8; 15],
    f14: K1,
    _p36: [u8; 15],
    f20: K1,
    _p37: [u8; 15],
    f33: K1,
    _p38: [u8; 15],
    f42: K1,
    _p39: [u8; 47],
    f43: K1,
    _p40: [u8; 15],
    f7: K1,
    _p41: [u8; 23],
    f11: K3,
    _p42: [u8; 31],
    f12: K3,
    _p43: [u8; 7],
    f17: K1,
    _p44: [u8; 7],
    f24: K1,
    _p45: [u8; 7],
    f25: K1,
    _p46: [u8; 7],
    f27: K3,
    _p47: [u8; 15],
    f44: K3,
    _p48: [u8; 23],
    f47: K1,
    _p49: [u8; 7],
    f55: K1,
    _p50: [u8; 23],
    f15: K1,
    _p51: [u8; 11],
    f16: K1,
    _p52: [u8; 11],
    f45: K1,
    _p53: [u8; 11],
    f23: K1,
    f38: K1,
    f46: K1,
    f50: K1,
    f54: K1,
}
impl serde::Serialize for SerStructFam50 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam50", 59)?;
        st.serialize_field("locus", &self.f0)?;
        st.serialize_field("perp_dexs", &self.f1)?;
        st.serialize_field("spot_books", &self.f2)?;
        st.serialize_field("agent_tracker", &self.f3)?;
        st.serialize_field("funding_distribute_guard", &self.f4)?;
        st.serialize_field("funding_update_guard", &self.f5)?;
        k3_serialize_field(&mut st, &self.f6)?;
        st.serialize_field("allowed_liquidators", &self.f7)?;
        k3_serialize_field(&mut st, &self.f8)?;
        k3_serialize_field(&mut st, &self.f9)?;
        k3_serialize_field(&mut st, &self.f10)?;
        k3_serialize_field(&mut st, &self.f11)?;
        k3_serialize_field(&mut st, &self.f12)?;
        st.serialize_field("scheduled_freeze_height", &self.f13)?;
        st.serialize_field("cancel_aggressive_orders_at_open_interest_cap_guard", &self.f14)?;
        st.serialize_field("last_hlp_cancel_time", &self.f15)?;
        st.serialize_field("post_only_until_time", &self.f16)?;
        st.serialize_field("post_only_until_height", &self.f17)?;
        k3_serialize_field(&mut st, &self.f18)?;
        k3_serialize_field(&mut st, &self.f19)?;
        st.serialize_field("book_empty_user_states_pruning_guard", &self.f20)?;
        k3_serialize_field(&mut st, &self.f21)?;
        k3_serialize_field(&mut st, &self.f22)?;
        st.serialize_field("spot_disabled", &self.f23)?;
        st.serialize_field("prune_agent_idx", &self.f24)?;
        st.serialize_field("max_hlp_withdraw_fraction_per_day", &self.f25)?;
        k3_serialize_field(&mut st, &self.f26)?;
        k3_serialize_field(&mut st, &self.f27)?;
        st.serialize_field("register_token_gas_auction", &self.f28)?;
        st.serialize_field("perp_deploy_gas_auction", &self.f29)?;
        st.serialize_field("spot_pair_deploy_gas_auction", &self.f30)?;
        k3_serialize_field(&mut st, &self.f31)?;
        k3_serialize_field(&mut st, &self.f32)?;
        st.serialize_field("begin_block_logic_guard", &self.f33)?;
        k3_serialize_field(&mut st, &self.f34)?;
        k3_serialize_field(&mut st, &self.f35)?;
        k3_serialize_field(&mut st, &self.f36)?;
        st.serialize_field("partial_liquidation_cooldown", &self.f37)?;
        st.serialize_field("evm_enabled", &self.f38)?;
        k3_serialize_field(&mut st, &self.f39)?;
        k3_serialize_field(&mut st, &self.f40)?;
        k3_serialize_field(&mut st, &self.f41)?;
        st.serialize_field("default_hip3_limits", &self.f42)?;
        st.serialize_field("hip3_stale_mark_px_guard", &self.f43)?;
        k3_serialize_field(&mut st, &self.f44)?;
        st.serialize_field("lvt", &self.f45)?;
        st.serialize_field("hip3_no_cross", &self.f46)?;
        st.serialize_field("initial_usdc_evm_system_balance", &self.f47)?;
        k3_serialize_field(&mut st, &self.f48)?;
        st.serialize_field("user_to_evm_to_l1_wei_remaining", &self.f49)?;
        st.serialize_field("dex_abstraction_enabled", &self.f50)?;
        k3_serialize_field(&mut st, &self.f51)?;
        k3_serialize_field(&mut st, &self.f52)?;
        k3_serialize_field(&mut st, &self.f53)?;
        st.serialize_field("pmi", &self.f54)?;
        st.serialize_field("pmn", &self.f55)?;
        k3_serialize_field(&mut st, &self.f56)?;
        k3_serialize_field(&mut st, &self.f57)?;
        k3_serialize_field(&mut st, &self.f58)?;
        st.end()
    }
}

#[repr(C)]
#[derive(Debug)]
struct SerStructFam51 {
    f0: K2,
    _p0: [u8; 2975],
    f8: K3,
    _p1: [u8; 487],
    f10: K3,
    _p2: [u8; 863],
    f13: K1,
    _p3: [u8; 15],
    f26: K3,
    _p4: [u8; 15],
    f31: K3,
    _p5: [u8; 9943],
    f37: K1,
    _p6: [u8; 15],
    f48: K3,
    _p7: [u8; 63],
    f51: K3,
    _p8: [u8; 39],
    f53: K3,
    _p9: [u8; 175],
    f58: K3,
    _p10: [u8; 247],
    f28: K1,
    _p11: [u8; 63],
    f29: K1,
    _p12: [u8; 63],
    f30: K1,
    _p13: [u8; 63],
    f1: K2S,
    _p14: [u8; 23],
    f2: K2S,
    _p15: [u8; 23],
    f3: K2,
    _p16: [u8; 359],
    f6: K3,
    _p17: [u8; 143],
    f18: K3,
    _p18: [u8; 87],
    f32: K3,
    _p19: [u8; 55],
    f52: K3,
    _p20: [u8; 31],
    f56: K3,
    _p21: [u8; 183],
    f57: K3,
    _p22: [u8; 183],
    f9: K3,
    _p23: [u8; 127],
    f19: K3,
    _p24: [u8; 31],
    f21: K3,
    _p25: [u8; 31],
    f22: K3,
    _p26: [u8; 47],
    f34: K3,
    _p27: [u8; 31],
    f35: K3,
    _p28: [u8; 31],
    f36: K3,
    _p29: [u8; 31],
    f39: K3,
    _p30: [u8; 71],
    f40: K3,
    _p31: [u8; 31],
    f41: K3,
    _p32: [u8; 119],
    f49: K1,
    _p33: [u8; 31],
    f4: K1,
    _p34: [u8; 15],
    f5: K1,
    _p35: [u8; 15],
    f14: K1,
    _p36: [u8; 15],
    f20: K1,
    _p37: [u8; 15],
    f33: K1,
    _p38: [u8; 15],
    f42: K1,
    _p39: [u8; 47],
    f43: K1,
    _p40: [u8; 15],
    f7: K1,
    _p41: [u8; 23],
    f11: K3,
    _p42: [u8; 31],
    f12: K3,
    _p43: [u8; 7],
    f17: K1,
    _p44: [u8; 7],
    f24: K1,
    _p45: [u8; 7],
    f25: K1,
    _p46: [u8; 7],
    f27: K3,
    _p47: [u8; 15],
    f44: K3,
    _p48: [u8; 23],
    f47: K1,
    _p49: [u8; 7],
    f55: K1,
    _p50: [u8; 23],
    f15: K1,
    _p51: [u8; 11],
    f16: K1,
    _p52: [u8; 11],
    f45: K1,
    _p53: [u8; 11],
    f23: K1,
    f38: K1,
    f46: K1,
    f50: K1,
    f54: K1,
}
impl serde::Serialize for SerStructFam51 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam51", 59)?;
        st.serialize_field("locus", &self.f0)?;
        st.serialize_field("perp_dexs", &self.f1)?;
        st.serialize_field("spot_books", &self.f2)?;
        st.serialize_field("agent_tracker", &self.f3)?;
        st.serialize_field("funding_distribute_guard", &self.f4)?;
        st.serialize_field("funding_update_guard", &self.f5)?;
        k3_serialize_field(&mut st, &self.f6)?;
        st.serialize_field("allowed_liquidators", &self.f7)?;
        k3_serialize_field(&mut st, &self.f8)?;
        k3_serialize_field(&mut st, &self.f9)?;
        k3_serialize_field(&mut st, &self.f10)?;
        k3_serialize_field(&mut st, &self.f11)?;
        k3_serialize_field(&mut st, &self.f12)?;
        st.serialize_field("scheduled_freeze_height", &self.f13)?;
        st.serialize_field("cancel_aggressive_orders_at_open_interest_cap_guard", &self.f14)?;
        st.serialize_field("last_hlp_cancel_time", &self.f15)?;
        st.serialize_field("post_only_until_time", &self.f16)?;
        st.serialize_field("post_only_until_height", &self.f17)?;
        k3_serialize_field(&mut st, &self.f18)?;
        k3_serialize_field(&mut st, &self.f19)?;
        st.serialize_field("book_empty_user_states_pruning_guard", &self.f20)?;
        k3_serialize_field(&mut st, &self.f21)?;
        k3_serialize_field(&mut st, &self.f22)?;
        st.serialize_field("spot_disabled", &self.f23)?;
        st.serialize_field("prune_agent_idx", &self.f24)?;
        st.serialize_field("max_hlp_withdraw_fraction_per_day", &self.f25)?;
        k3_serialize_field(&mut st, &self.f26)?;
        k3_serialize_field(&mut st, &self.f27)?;
        st.serialize_field("register_token_gas_auction", &self.f28)?;
        st.serialize_field("perp_deploy_gas_auction", &self.f29)?;
        st.serialize_field("spot_pair_deploy_gas_auction", &self.f30)?;
        k3_serialize_field(&mut st, &self.f31)?;
        k3_serialize_field(&mut st, &self.f32)?;
        st.serialize_field("begin_block_logic_guard", &self.f33)?;
        k3_serialize_field(&mut st, &self.f34)?;
        k3_serialize_field(&mut st, &self.f35)?;
        k3_serialize_field(&mut st, &self.f36)?;
        st.serialize_field("partial_liquidation_cooldown", &self.f37)?;
        st.serialize_field("evm_enabled", &self.f38)?;
        k3_serialize_field(&mut st, &self.f39)?;
        k3_serialize_field(&mut st, &self.f40)?;
        k3_serialize_field(&mut st, &self.f41)?;
        st.serialize_field("default_hip3_limits", &self.f42)?;
        st.serialize_field("hip3_stale_mark_px_guard", &self.f43)?;
        k3_serialize_field(&mut st, &self.f44)?;
        st.serialize_field("lvt", &self.f45)?;
        st.serialize_field("hip3_no_cross", &self.f46)?;
        st.serialize_field("initial_usdc_evm_system_balance", &self.f47)?;
        k3_serialize_field(&mut st, &self.f48)?;
        st.serialize_field("user_to_evm_to_l1_wei_remaining", &self.f49)?;
        st.serialize_field("dex_abstraction_enabled", &self.f50)?;
        k3_serialize_field(&mut st, &self.f51)?;
        k3_serialize_field(&mut st, &self.f52)?;
        k3_serialize_field(&mut st, &self.f53)?;
        st.serialize_field("pmi", &self.f54)?;
        st.serialize_field("pmn", &self.f55)?;
        k3_serialize_field(&mut st, &self.f56)?;
        k3_serialize_field(&mut st, &self.f57)?;
        k3_serialize_field(&mut st, &self.f58)?;
        st.end()
    }
}

struct CollectStrTrigger(u64);
impl serde::Serialize for CollectStrTrigger {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&format_args!("0x{:x}", self.0))
    }
}

#[inline(never)]
fn pin_ser<T: serde::Serialize, S: serde::Serializer>() {
    let f: fn(&T, S) -> Result<S::Ok, S::Error> = <T as serde::Serialize>::serialize::<S>;
    core::hint::black_box(f);
}

#[inline(never)]
fn exercise_triggers(n: u64) {
    use serde_json::ser::PrettyFormatter;
    let c = CollectStrTrigger(n);
    pin_ser::<CollectStrTrigger, &mut serde_json::Serializer<&mut Vec<u8>>>();
    pin_ser::<CollectStrTrigger, &mut serde_json::Serializer<Vec<u8>>>();
    pin_ser::<CollectStrTrigger, &mut serde_json::Serializer<&mut Vec<u8>, PrettyFormatter<'_>>>();
    pin_ser::<CollectStrTrigger, &mut serde_json::Serializer<Vec<u8>, PrettyFormatter<'_>>>();
    let _ = core::hint::black_box(serde_json::to_vec(&c));
    let _ = core::hint::black_box(serde_json::to_vec_pretty(&c));
}

#[inline(never)]
fn exercise_ser_json<T: serde::Serialize>() {
    use rmp_serde::config::{DefaultConfig, StructMapConfig};
    use serde_json::ser::PrettyFormatter;
    pin_ser::<T, &mut serde_json::Serializer<&mut Vec<u8>>>();
    pin_ser::<T, &mut serde_json::Serializer<Vec<u8>>>();
    pin_ser::<T, &mut serde_json::Serializer<&mut Vec<u8>, PrettyFormatter<'_>>>();
    pin_ser::<T, &mut serde_json::Serializer<Vec<u8>, PrettyFormatter<'_>>>();
    pin_ser::<T, &mut serde_json::Serializer<&mut BufWriter<std::fs::File>>>();
    pin_ser::<T, serde_json::value::Serializer>();
    pin_ser::<T, &mut rmp_serde::Serializer<&mut Vec<u8>>>();
    pin_ser::<T, &mut rmp_serde::Serializer<&mut Vec<u8>, StructMapConfig<DefaultConfig>>>();
}


fn main() {
    let n: usize = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    if n == 0 { return; }
    exercise_triggers(n as u64);
    exercise_ser_json::<SerStructFam50>();
    exercise_ser_json::<SerStructFam51>();
}
