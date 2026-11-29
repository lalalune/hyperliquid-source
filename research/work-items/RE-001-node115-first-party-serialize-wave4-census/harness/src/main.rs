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
struct SerStructFam0 {
    f0: K2,
    _p0: [u8; 2975],
    f8: K3,
    _p1: [u8; 487],
    f10: K3,
    _p2: [u8; 863],
    f13: K3,
    _p3: [u8; 15],
    f26: K3,
    _p4: [u8; 15],
    f31: K3,
    _p5: [u8; 2999],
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
    f49: K3,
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
    f42: K3,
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
impl serde::Serialize for SerStructFam0 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam0", 59)?;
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
        k3_serialize_field(&mut st, &self.f13)?;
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
        k3_serialize_field(&mut st, &self.f42)?;
        st.serialize_field("hip3_stale_mark_px_guard", &self.f43)?;
        k3_serialize_field(&mut st, &self.f44)?;
        st.serialize_field("lvt", &self.f45)?;
        st.serialize_field("hip3_no_cross", &self.f46)?;
        st.serialize_field("initial_usdc_evm_system_balance", &self.f47)?;
        k3_serialize_field(&mut st, &self.f48)?;
        k3_serialize_field(&mut st, &self.f49)?;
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
struct SerStructFam1 {
    f2: K1,
    _p0: [u8; 15],
    f1: K2,
    _p1: [u8; 79],
    f0: K1,
    _p2: [u8; 31],
    f10: K3,
    _p3: [u8; 31],
    f6: K3,
    _p4: [u8; 15],
    f3: K2,
    _p5: [u8; 15],
    f11: K1,
    _p6: [u8; 7],
    f7: K1,
    _p7: [u8; 7],
    f9: K1,
    _p8: [u8; 23],
    f8: K1,
    _p9: [u8; 11],
    f4: K1,
    f5: K1,
}
impl serde::Serialize for SerStructFam1 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam1", 12)?;
        st.serialize_field("uta", &self.f0)?;
        st.serialize_field("mou", &self.f1)?;
        st.serialize_field("sgd", &self.f2)?;
        st.serialize_field("sog", &self.f3)?;
        st.serialize_field("tde", &self.f4)?;
        st.serialize_field("tce", &self.f5)?;
        k3_serialize_field(&mut st, &self.f6)?;
        st.serialize_field("mtpt", &self.f7)?;
        st.serialize_field("pmc", &self.f8)?;
        st.serialize_field("sre", &self.f9)?;
        k3_serialize_field(&mut st, &self.f10)?;
        st.serialize_field("aci", &self.f11)?;
        st.end()
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam2 {
    f0: K1,
    _p0: [u8; 23],
    f1: K2S,
    _p1: [u8; 23],
    f3: K1,
    _p2: [u8; 23],
    f11: K3,
    _p3: [u8; 471],
    f13: K3,
    _p4: [u8; 71],
    f2: K1,
    _p5: [u8; 31],
    f5: K3,
    _p6: [u8; 31],
    f7: K3,
    _p7: [u8; 31],
    f8: K3,
    _p8: [u8; 31],
    f10: K3,
    _p9: [u8; 31],
    f12: K3,
    _p10: [u8; 31],
    f6: K1,
    _p11: [u8; 23],
    f9: K1,
    _p12: [u8; 23],
    f4: K1,
}
impl serde::Serialize for SerStructFam2 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam2", 14)?;
        st.serialize_field("spot_infos", &self.f0)?;
        st.serialize_field("token_infos", &self.f1)?;
        st.serialize_field("token_id_to_token", &self.f2)?;
        st.serialize_field("canonical_tokens2", &self.f3)?;
        st.serialize_field("allow_duplicate_token_names", &self.f4)?;
        k3_serialize_field(&mut st, &self.f5)?;
        st.serialize_field("liquid_base_tokens", &self.f6)?;
        k3_serialize_field(&mut st, &self.f7)?;
        k3_serialize_field(&mut st, &self.f8)?;
        st.serialize_field("liquid_quote_tokens", &self.f9)?;
        k3_serialize_field(&mut st, &self.f10)?;
        k3_serialize_field(&mut st, &self.f11)?;
        k3_serialize_field(&mut st, &self.f12)?;
        k3_serialize_field(&mut st, &self.f13)?;
        st.end()
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam3 {
    f3: K2,
    _p0: [u8; 31],
    f0: K1,
    _p1: [u8; 7],
    f5: K3,
    _p2: [u8; 87],
    f1: K2,
    _p3: [u8; 19],
    f2: K2,
    _p4: [u8; 19],
    f4: K1,
}
impl serde::Serialize for SerStructFam3 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam3", 6)?;
        st.serialize_field("token", &self.f0)?;
        st.serialize_field("system_address", &self.f1)?;
        st.serialize_field("contract", &self.f2)?;
        st.serialize_field("wei", &self.f3)?;
        st.serialize_field("user", &self.f4)?;
        k3_serialize_field(&mut st, &self.f5)?;
        st.end()
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam4 {
    f17: K3,
    _p0: [u8; 71],
    f18: K3,
    _p1: [u8; 71],
    f19: K3,
    _p2: [u8; 71],
    f20: K3,
    _p3: [u8; 71],
    f14: K3,
    _p4: [u8; 31],
    f15: K3,
    _p5: [u8; 31],
    f0: K1,
    _p6: [u8; 7],
    f1: K1,
    _p7: [u8; 7],
    f2: K1,
    _p8: [u8; 7],
    f4: K1,
    _p9: [u8; 7],
    f5: K1,
    _p10: [u8; 7],
    f7: K1,
    _p11: [u8; 7],
    f8: K1,
    _p12: [u8; 7],
    f9: K1,
    _p13: [u8; 7],
    f10: K1,
    _p14: [u8; 7],
    f11: K1,
    _p15: [u8; 7],
    f12: K1,
    _p16: [u8; 7],
    f16: K3,
    _p17: [u8; 23],
    f3: K1,
    f6: K1,
    f13: K1,
}
impl serde::Serialize for SerStructFam4 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam4", 21)?;
        st.serialize_field("nou", &self.f0)?;
        st.serialize_field("nqu", &self.f1)?;
        st.serialize_field("fs", &self.f2)?;
        st.serialize_field("l", &self.f3)?;
        st.serialize_field("ndo", &self.f4)?;
        st.serialize_field("mut", &self.f5)?;
        st.serialize_field("uoa", &self.f6)?;
        st.serialize_field("mdo", &self.f7)?;
        st.serialize_field("mdod", &self.f8)?;
        st.serialize_field("mnd", &self.f9)?;
        st.serialize_field("mao", &self.f10)?;
        st.serialize_field("mnao", &self.f11)?;
        st.serialize_field("mnaq", &self.f12)?;
        st.serialize_field("den", &self.f13)?;
        k3_serialize_field(&mut st, &self.f14)?;
        k3_serialize_field(&mut st, &self.f15)?;
        k3_serialize_field(&mut st, &self.f16)?;
        k3_serialize_field(&mut st, &self.f17)?;
        k3_serialize_field(&mut st, &self.f18)?;
        k3_serialize_field(&mut st, &self.f19)?;
        k3_serialize_field(&mut st, &self.f20)?;
        st.end()
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam5 {
    f1: K2S,
    _p0: [u8; 55],
    f2: K2,
    _p1: [u8; 71],
    f3: K2,
    _p2: [u8; 39],
    f0: K2,
    _p3: [u8; 63],
    f5: K3,
    _p4: [u8; 31],
    f6: K1,
    _p5: [u8; 7],
    f4: K3,
    _p6: [u8; 7],
    f7: K1,
}
impl serde::Serialize for SerStructFam5 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam5", 8)?;
        st.serialize_field("halfs", &self.f0)?;
        st.serialize_field("oid_to_key", &self.f1)?;
        st.serialize_field("cloid_tracker", &self.f2)?;
        st.serialize_field("bod", &self.f3)?;
        k3_serialize_field(&mut st, &self.f4)?;
        k3_serialize_field(&mut st, &self.f5)?;
        st.serialize_field("last_trade_px", &self.f6)?;
        st.serialize_field("total_sz", &self.f7)?;
        st.end()
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam6 {
    f3: K1,
    _p0: [u8; 15],
    f0: K1,
    _p1: [u8; 7],
    f1: K2,
    _p2: [u8; 15],
    f2: K1,
    _p3: [u8; 7],
    f4: K1,
    _p4: [u8; 7],
    f7: K1,
    _p5: [u8; 7],
    f8: K1,
    _p6: [u8; 7],
    f9: K1,
    _p7: [u8; 7],
    f10: K3,
    _p8: [u8; 7],
    f12: K1,
    _p9: [u8; 7],
    f5: K1,
    _p10: [u8; 11],
    f6: K1,
    _p11: [u8; 11],
    f11: K1,
}
impl serde::Serialize for SerStructFam6 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam6", 13)?;
        st.serialize_field("hardfork_height", &self.f0)?;
        st.serialize_field("hardfork", &self.f1)?;
        st.serialize_field("height", &self.f2)?;
        st.serialize_field("tx_index", &self.f3)?;
        st.serialize_field("round", &self.f4)?;
        st.serialize_field("time", &self.f5)?;
        st.serialize_field("prev_time", &self.f6)?;
        st.serialize_field("next_oid", &self.f7)?;
        st.serialize_field("next_lid", &self.f8)?;
        st.serialize_field("next_twap_id", &self.f9)?;
        k3_serialize_field(&mut st, &self.f10)?;
        st.serialize_field("use_system_nonce", &self.f11)?;
        st.serialize_field("mac", &self.f12)?;
        st.end()
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam7 {
    f0: K2S,
    _p0: [u8; 71],
    f1: K2S,
    _p1: [u8; 71],
    f2: K2S,
    _p2: [u8; 71],
    f3: K2S,
    _p3: [u8; 71],
    f4: K3,
}
impl serde::Serialize for SerStructFam7 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam7", 5)?;
        st.serialize_field("user_to_main_agent", &self.f0)?;
        st.serialize_field("user_to_extra_agents", &self.f1)?;
        st.serialize_field("agent_to_user", &self.f2)?;
        st.serialize_field("address_to_nonce_set", &self.f3)?;
        k3_serialize_field(&mut st, &self.f4)?;
        st.end()
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam8 {
    f1: K1,
    _p0: [u8; 23],
    f2: K1,
    _p1: [u8; 23],
    f4: K1,
    _p2: [u8; 7],
    f0: K2,
    _p3: [u8; 3],
    f5: K3,
    _p4: [u8; 19],
    f3: K1,
}
impl serde::Serialize for SerStructFam8 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam8", 6)?;
        st.serialize_field("node_ip", &self.f0)?;
        st.serialize_field("name", &self.f1)?;
        st.serialize_field("description", &self.f2)?;
        st.serialize_field("delegations_disabled", &self.f3)?;
        st.serialize_field("commission_bps", &self.f4)?;
        k3_serialize_field(&mut st, &self.f5)?;
        st.end()
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam9 {
    f0: K1,
    _p0: [u8; 23],
    f2: K1,
    _p1: [u8; 23],
    f3: K1,
    _p2: [u8; 3],
    f4: K3,
    f1: K1,
}
impl serde::Serialize for SerStructFam9 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam9", 5)?;
        st.serialize_field("coin", &self.f0)?;
        st.serialize_field("szDecimals", &self.f1)?;
        st.serialize_field("oraclePx", &self.f2)?;
        st.serialize_field("marginTableId", &self.f3)?;
        k3_serialize_field(&mut st, &self.f4)?;
        st.end()
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam10 {
    f11: K1,
    _p0: [u8; 15],
    f0: K1,
    _p1: [u8; 23],
    f10: K3,
    _p2: [u8; 15],
    f3: K1,
    _p3: [u8; 7],
    f4: K1,
    _p4: [u8; 7],
    f5: K1,
    _p5: [u8; 7],
    f6: K1,
    _p6: [u8; 7],
    f9: K1,
    _p7: [u8; 7],
    f1: K1,
    _p8: [u8; 19],
    f2: K1,
    f7: K1,
    f8: K1,
}
impl serde::Serialize for SerStructFam10 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam10", 12)?;
        st.serialize_field("coin", &self.f0)?;
        st.serialize_field("user", &self.f1)?;
        st.serialize_field("side", &self.f2)?;
        st.serialize_field("sz", &self.f3)?;
        st.serialize_field("executedSz", &self.f4)?;
        st.serialize_field("executedNtl", &self.f5)?;
        st.serialize_field("minutes", &self.f6)?;
        st.serialize_field("reduceOnly", &self.f7)?;
        st.serialize_field("randomize", &self.f8)?;
        st.serialize_field("timestamp", &self.f9)?;
        k3_serialize_field(&mut st, &self.f10)?;
        st.serialize_field("stopPx", &self.f11)?;
        st.end()
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam11 {
    f3: K1,
    _p0: [u8; 15],
    f7: K1,
    _p1: [u8; 15],
    f0: K1,
    _p2: [u8; 23],
    f2: K1,
    _p3: [u8; 15],
    f1: K1,
    _p4: [u8; 7],
    f4: K1,
    _p5: [u8; 7],
    f5: K1,
    _p6: [u8; 7],
    f6: K1,
    _p7: [u8; 7],
    f8: K1,
    _p8: [u8; 7],
    f10: K3,
    _p9: [u8; 23],
    f9: K3,
}
impl serde::Serialize for SerStructFam11 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam11", 11)?;
        st.serialize_field("coin", &self.f0)?;
        st.serialize_field("szi", &self.f1)?;
        st.serialize_field("leverage", &self.f2)?;
        st.serialize_field("entryPx", &self.f3)?;
        st.serialize_field("positionValue", &self.f4)?;
        st.serialize_field("unrealizedPnl", &self.f5)?;
        st.serialize_field("returnOnEquity", &self.f6)?;
        st.serialize_field("liquidationPx", &self.f7)?;
        st.serialize_field("marginUsed", &self.f8)?;
        k3_serialize_field(&mut st, &self.f9)?;
        k3_serialize_field(&mut st, &self.f10)?;
        st.end()
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam12 {
    f0: K2S,
    _p0: [u8; 71],
    f4: K3,
    _p1: [u8; 71],
    f3: K1,
    _p2: [u8; 31],
    f1: K2S,
    _p3: [u8; 23],
    f5: K3,
    _p4: [u8; 23],
    f2: K1,
}
impl serde::Serialize for SerStructFam12 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam12", 6)?;
        st.serialize_field("user_to_state", &self.f0)?;
        st.serialize_field("users_with_positions", &self.f1)?;
        st.serialize_field("check_all_users_for_liquidatables", &self.f2)?;
        st.serialize_field("asset_to_oi_szi", &self.f3)?;
        k3_serialize_field(&mut st, &self.f4)?;
        k3_serialize_field(&mut st, &self.f5)?;
        st.end()
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam13 {
    f1: K2,
    _p0: [u8; 47],
    f6: K3,
    _p1: [u8; 23],
    f5: K3,
    _p2: [u8; 31],
    f0: K1,
    _p3: [u8; 31],
    f2: K1,
    _p4: [u8; 7],
    f3: K1,
    _p5: [u8; 7],
    f4: K1,
    _p6: [u8; 19],
    f7: K1,
}
impl serde::Serialize for SerStructFam13 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam13", 8)?;
        st.serialize_field("rates", &self.f0)?;
        st.serialize_field("tiers", &self.f1)?;
        st.serialize_field("referral_discount", &self.f2)?;
        st.serialize_field("referrer_keep", &self.f3)?;
        st.serialize_field("destination", &self.f4)?;
        k3_serialize_field(&mut st, &self.f5)?;
        k3_serialize_field(&mut st, &self.f6)?;
        st.serialize_field("weigh_spot_volume_double", &self.f7)?;
        st.end()
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam14 {
    f0: K2,
    _p0: [u8; 127],
    f2: K2,
    _p1: [u8; 1519],
    f8: K3,
    _p2: [u8; 335],
    f1: K2S,
    _p3: [u8; 23],
    f3: K2,
    _p4: [u8; 399],
    f4: K3,
    _p5: [u8; 71],
    f11: K3,
    _p6: [u8; 71],
    f7: K3,
    _p7: [u8; 31],
    f12: K3,
    _p8: [u8; 31],
    f15: K3,
    _p9: [u8; 63],
    f10: K3,
    _p10: [u8; 255],
    f9: K1,
    _p11: [u8; 23],
    f14: K1,
    _p12: [u8; 7],
    f6: K1,
    f13: K3,
    f5: K1,
    f16: K3,
}
impl serde::Serialize for SerStructFam14 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam14", 17)?;
        st.serialize_field("ctx", &self.f0)?;
        st.serialize_field("cls", &self.f1)?;
        st.serialize_field("scl", &self.f2)?;
        st.serialize_field("ftr", &self.f3)?;
        k3_serialize_field(&mut st, &self.f4)?;
        st.serialize_field("chn", &self.f5)?;
        st.serialize_field("pdl", &self.f6)?;
        k3_serialize_field(&mut st, &self.f7)?;
        k3_serialize_field(&mut st, &self.f8)?;
        st.serialize_field("qus", &self.f9)?;
        k3_serialize_field(&mut st, &self.f10)?;
        k3_serialize_field(&mut st, &self.f11)?;
        k3_serialize_field(&mut st, &self.f12)?;
        k3_serialize_field(&mut st, &self.f13)?;
        st.serialize_field("pmu", &self.f14)?;
        k3_serialize_field(&mut st, &self.f15)?;
        k3_serialize_field(&mut st, &self.f16)?;
        st.end()
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam15 {
    f0: K2,
    _p0: [u8; 127],
    f2: K2,
    _p1: [u8; 1519],
    f8: K3,
    _p2: [u8; 335],
    f16: K3,
    _p3: [u8; 2927],
    f1: K2S,
    _p4: [u8; 23],
    f3: K2,
    _p5: [u8; 399],
    f4: K3,
    _p6: [u8; 71],
    f11: K3,
    _p7: [u8; 71],
    f7: K3,
    _p8: [u8; 31],
    f12: K3,
    _p9: [u8; 31],
    f15: K3,
    _p10: [u8; 63],
    f10: K3,
    _p11: [u8; 255],
    f9: K1,
    _p12: [u8; 23],
    f14: K1,
    _p13: [u8; 7],
    f6: K1,
    f13: K3,
    f5: K1,
}
impl serde::Serialize for SerStructFam15 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam15", 17)?;
        st.serialize_field("ctx", &self.f0)?;
        st.serialize_field("cls", &self.f1)?;
        st.serialize_field("scl", &self.f2)?;
        st.serialize_field("ftr", &self.f3)?;
        k3_serialize_field(&mut st, &self.f4)?;
        st.serialize_field("chn", &self.f5)?;
        st.serialize_field("pdl", &self.f6)?;
        k3_serialize_field(&mut st, &self.f7)?;
        k3_serialize_field(&mut st, &self.f8)?;
        st.serialize_field("qus", &self.f9)?;
        k3_serialize_field(&mut st, &self.f10)?;
        k3_serialize_field(&mut st, &self.f11)?;
        k3_serialize_field(&mut st, &self.f12)?;
        k3_serialize_field(&mut st, &self.f13)?;
        st.serialize_field("pmu", &self.f14)?;
        k3_serialize_field(&mut st, &self.f15)?;
        k3_serialize_field(&mut st, &self.f16)?;
        st.end()
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam16 {
    f12: K3,
    _p0: [u8; 87],
    f9: K3,
    _p1: [u8; 47],
    f21: K3,
    _p2: [u8; 31],
    f13: K1,
    _p3: [u8; 15],
    f14: K1,
    _p4: [u8; 15],
    f15: K1,
    _p5: [u8; 15],
    f17: K1,
    _p6: [u8; 15],
    f18: K1,
    _p7: [u8; 15],
    f16: K1,
    _p8: [u8; 23],
    f4: K1,
    _p9: [u8; 7],
    f5: K1,
    _p10: [u8; 7],
    f7: K1,
    _p11: [u8; 7],
    f8: K1,
    _p12: [u8; 7],
    f10: K1,
    _p13: [u8; 7],
    f11: K1,
    _p14: [u8; 7],
    f20: K1,
    _p15: [u8; 7],
    f0: K1,
    f1: K1,
    f2: K1,
    f3: K1,
    f6: K1,
    f19: K1,
}
impl serde::Serialize for SerStructFam16 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam16", 22)?;
        st.serialize_field("dp", &self.f0)?;
        st.serialize_field("du", &self.f1)?;
        st.serialize_field("o", &self.f2)?;
        st.serialize_field("os", &self.f3)?;
        st.serialize_field("pmmt", &self.f4)?;
        st.serialize_field("pmmu", &self.f5)?;
        st.serialize_field("e", &self.f6)?;
        st.serialize_field("pmv", &self.f7)?;
        st.serialize_field("pma", &self.f8)?;
        k3_serialize_field(&mut st, &self.f9)?;
        st.serialize_field("p", &self.f10)?;
        st.serialize_field("n", &self.f11)?;
        k3_serialize_field(&mut st, &self.f12)?;
        st.serialize_field("bog", &self.f13)?;
        st.serialize_field("pmdl", &self.f14)?;
        st.serialize_field("pml", &self.f15)?;
        st.serialize_field("uobc", &self.f16)?;
        st.serialize_field("ubgl", &self.f17)?;
        st.serialize_field("ubul", &self.f18)?;
        st.serialize_field("bwo", &self.f19)?;
        st.serialize_field("mbs", &self.f20)?;
        k3_serialize_field(&mut st, &self.f21)?;
        st.end()
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam17 {
    f0: K2,
    _p0: [u8; 127],
    f2: K2,
    _p1: [u8; 1519],
    f8: K3,
    _p2: [u8; 335],
    f1: K2S,
    _p3: [u8; 23],
    f3: K2,
    _p4: [u8; 399],
    f4: K3,
    _p5: [u8; 71],
    f11: K3,
    _p6: [u8; 71],
    f7: K3,
    _p7: [u8; 31],
    f12: K3,
    _p8: [u8; 31],
    f15: K3,
    _p9: [u8; 63],
    f10: K3,
    _p10: [u8; 255],
    f9: K3,
    _p11: [u8; 23],
    f14: K3,
    _p12: [u8; 7],
    f6: K1,
    f13: K3,
    f5: K3,
    f16: K3,
}
impl serde::Serialize for SerStructFam17 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam17", 17)?;
        st.serialize_field("ctx", &self.f0)?;
        st.serialize_field("cls", &self.f1)?;
        st.serialize_field("scl", &self.f2)?;
        st.serialize_field("ftr", &self.f3)?;
        k3_serialize_field(&mut st, &self.f4)?;
        k3_serialize_field(&mut st, &self.f5)?;
        st.serialize_field("pdl", &self.f6)?;
        k3_serialize_field(&mut st, &self.f7)?;
        k3_serialize_field(&mut st, &self.f8)?;
        k3_serialize_field(&mut st, &self.f9)?;
        k3_serialize_field(&mut st, &self.f10)?;
        k3_serialize_field(&mut st, &self.f11)?;
        k3_serialize_field(&mut st, &self.f12)?;
        k3_serialize_field(&mut st, &self.f13)?;
        k3_serialize_field(&mut st, &self.f14)?;
        k3_serialize_field(&mut st, &self.f15)?;
        k3_serialize_field(&mut st, &self.f16)?;
        st.end()
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam18 {
    f12: K3,
    _p0: [u8; 87],
    f9: K3,
    _p1: [u8; 47],
    f21: K3,
    _p2: [u8; 31],
    f13: K1,
    _p3: [u8; 15],
    f14: K1,
    _p4: [u8; 15],
    f15: K1,
    _p5: [u8; 15],
    f17: K1,
    _p6: [u8; 15],
    f18: K1,
    _p7: [u8; 15],
    f16: K3,
    _p8: [u8; 23],
    f4: K1,
    _p9: [u8; 7],
    f5: K1,
    _p10: [u8; 7],
    f7: K1,
    _p11: [u8; 7],
    f8: K3,
    _p12: [u8; 7],
    f10: K1,
    _p13: [u8; 7],
    f11: K1,
    _p14: [u8; 7],
    f20: K1,
    _p15: [u8; 7],
    f0: K1,
    f1: K1,
    f2: K1,
    f3: K1,
    f6: K1,
    f19: K1,
}
impl serde::Serialize for SerStructFam18 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam18", 22)?;
        st.serialize_field("dp", &self.f0)?;
        st.serialize_field("du", &self.f1)?;
        st.serialize_field("o", &self.f2)?;
        st.serialize_field("os", &self.f3)?;
        st.serialize_field("pmmt", &self.f4)?;
        st.serialize_field("pmmu", &self.f5)?;
        st.serialize_field("e", &self.f6)?;
        st.serialize_field("pmv", &self.f7)?;
        k3_serialize_field(&mut st, &self.f8)?;
        k3_serialize_field(&mut st, &self.f9)?;
        st.serialize_field("p", &self.f10)?;
        st.serialize_field("n", &self.f11)?;
        k3_serialize_field(&mut st, &self.f12)?;
        st.serialize_field("bog", &self.f13)?;
        st.serialize_field("pmdl", &self.f14)?;
        st.serialize_field("pml", &self.f15)?;
        k3_serialize_field(&mut st, &self.f16)?;
        st.serialize_field("ubgl", &self.f17)?;
        st.serialize_field("ubul", &self.f18)?;
        st.serialize_field("bwo", &self.f19)?;
        st.serialize_field("mbs", &self.f20)?;
        k3_serialize_field(&mut st, &self.f21)?;
        st.end()
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam19 {
    f1: K1,
    _p0: [u8; 23],
    f2: K1,
    _p1: [u8; 23],
    f3: K2,
    _p2: [u8; 47],
    f4: K3,
    _p3: [u8; 47],
    f0: K1,
}
impl serde::Serialize for SerStructFam19 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam19", 5)?;
        st.serialize_field("outcome", &self.f0)?;
        st.serialize_field("settleFraction", &self.f1)?;
        st.serialize_field("details", &self.f2)?;
        st.serialize_field("nameAndDescription", &self.f3)?;
        k3_serialize_field(&mut st, &self.f4)?;
        st.end()
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam20 {
    f0: K2,
    _p0: [u8; 175],
    f2: K2S,
    _p1: [u8; 71],
    f3: K1,
    _p2: [u8; 31],
    f4: K3,
    _p3: [u8; 31],
    f8: K3,
    _p4: [u8; 31],
    f1: K2S,
    _p5: [u8; 23],
    f5: K1,
    _p6: [u8; 7],
    f6: K1,
    _p7: [u8; 7],
    f7: K1,
    _p8: [u8; 7],
    f9: K1,
}
impl serde::Serialize for SerStructFam20 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam20", 10)?;
        st.serialize_field("fee_schedule", &self.f0)?;
        st.serialize_field("unrewarded_users", &self.f1)?;
        st.serialize_field("user_states", &self.f2)?;
        st.serialize_field("referrer_states", &self.f3)?;
        k3_serialize_field(&mut st, &self.f4)?;
        st.serialize_field("referral_bucket_millis", &self.f5)?;
        st.serialize_field("total_fees_collected", &self.f6)?;
        st.serialize_field("total_spot_fees_collected", &self.f7)?;
        k3_serialize_field(&mut st, &self.f8)?;
        st.serialize_field("trials_disabled", &self.f9)?;
        st.end()
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam21 {
    f4: K1,
    _p0: [u8; 15],
    f11: K1,
    _p1: [u8; 15],
    f12: K1,
    _p2: [u8; 15],
    f13: K1,
    _p3: [u8; 15],
    f14: K1,
    _p4: [u8; 15],
    f1: K1,
    _p5: [u8; 7],
    f2: K1,
    _p6: [u8; 7],
    f3: K1,
    _p7: [u8; 7],
    f5: K1,
    _p8: [u8; 7],
    f6: K1,
    _p9: [u8; 7],
    f7: K1,
    _p10: [u8; 7],
    f8: K1,
    _p11: [u8; 7],
    f9: K1,
    _p12: [u8; 7],
    f10: K1,
    _p13: [u8; 7],
    f0: K1,
    _p14: [u8; 11],
    f15: K3,
}
impl serde::Serialize for SerStructFam21 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam21", 16)?;
        st.serialize_field("time", &self.f0)?;
        st.serialize_field("total_n", &self.f1)?;
        st.serialize_field("total_mean", &self.f2)?;
        st.serialize_field("n_buffer", &self.f3)?;
        st.serialize_field("work_frac", &self.f4)?;
        st.serialize_field("mean", &self.f5)?;
        st.serialize_field("med", &self.f6)?;
        st.serialize_field("p90", &self.f7)?;
        st.serialize_field("p95", &self.f8)?;
        st.serialize_field("max", &self.f9)?;
        st.serialize_field("std_dev", &self.f10)?;
        st.serialize_field("bucket_mean", &self.f11)?;
        st.serialize_field("bucket_work_frac", &self.f12)?;
        st.serialize_field("bucket_n", &self.f13)?;
        st.serialize_field("bucket_n_orig", &self.f14)?;
        k3_serialize_field(&mut st, &self.f15)?;
        st.end()
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam22 {
    f0: K2,
    _p0: [u8; 175],
    f2: K2S,
    _p1: [u8; 71],
    f3: K1,
    _p2: [u8; 31],
    f4: K3,
    _p3: [u8; 31],
    f8: K3,
    _p4: [u8; 31],
    f1: K2S,
    _p5: [u8; 23],
    f5: K1,
    _p6: [u8; 7],
    f6: K3,
    _p7: [u8; 7],
    f7: K1,
    _p8: [u8; 7],
    f9: K1,
}
impl serde::Serialize for SerStructFam22 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam22", 10)?;
        st.serialize_field("fee_schedule", &self.f0)?;
        st.serialize_field("unrewarded_users", &self.f1)?;
        st.serialize_field("user_states", &self.f2)?;
        st.serialize_field("referrer_states", &self.f3)?;
        k3_serialize_field(&mut st, &self.f4)?;
        st.serialize_field("referral_bucket_millis", &self.f5)?;
        k3_serialize_field(&mut st, &self.f6)?;
        st.serialize_field("total_spot_fees_collected", &self.f7)?;
        k3_serialize_field(&mut st, &self.f8)?;
        st.serialize_field("trials_disabled", &self.f9)?;
        st.end()
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam23 {
    f0: K1,
    _p0: [u8; 23],
    f6: K1,
    _p1: [u8; 23],
    f9: K3,
    _p2: [u8; 23],
    f12: K1,
    _p3: [u8; 23],
    f2: K1,
    _p4: [u8; 7],
    f3: K1,
    _p5: [u8; 7],
    f4: K1,
    _p6: [u8; 7],
    f5: K1,
    _p7: [u8; 7],
    f8: K1,
    _p8: [u8; 7],
    f13: K1,
    _p9: [u8; 7],
    f1: K1,
    f7: K1,
    f10: K1,
    f11: K1,
    f15: K1,
    _p10: [u8; 16],
    f14: K3,
}
impl serde::Serialize for SerStructFam23 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam23", 16)?;
        st.serialize_field("coin", &self.f0)?;
        st.serialize_field("side", &self.f1)?;
        st.serialize_field("limitPx", &self.f2)?;
        st.serialize_field("sz", &self.f3)?;
        st.serialize_field("oid", &self.f4)?;
        st.serialize_field("timestamp", &self.f5)?;
        st.serialize_field("triggerCondition", &self.f6)?;
        st.serialize_field("isTrigger", &self.f7)?;
        st.serialize_field("triggerPx", &self.f8)?;
        k3_serialize_field(&mut st, &self.f9)?;
        st.serialize_field("isPositionTpsl", &self.f10)?;
        st.serialize_field("reduceOnly", &self.f11)?;
        st.serialize_field("orderType", &self.f12)?;
        st.serialize_field("origSz", &self.f13)?;
        k3_serialize_field(&mut st, &self.f14)?;
        st.serialize_field("cloid", &self.f15)?;
        st.end()
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam24 {
    f0: K1,
    _p0: [u8; 23],
    f6: K1,
    _p1: [u8; 23],
    f9: K1,
    _p2: [u8; 23],
    f12: K1,
    _p3: [u8; 23],
    f2: K1,
    _p4: [u8; 7],
    f3: K1,
    _p5: [u8; 7],
    f4: K3,
    _p6: [u8; 7],
    f5: K1,
    _p7: [u8; 7],
    f8: K1,
    _p8: [u8; 7],
    f13: K1,
    _p9: [u8; 7],
    f1: K1,
    f7: K1,
    f10: K1,
    f11: K1,
    f15: K3,
    _p10: [u8; 16],
    f14: K3,
}
impl serde::Serialize for SerStructFam24 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam24", 16)?;
        st.serialize_field("coin", &self.f0)?;
        st.serialize_field("side", &self.f1)?;
        st.serialize_field("limitPx", &self.f2)?;
        st.serialize_field("sz", &self.f3)?;
        k3_serialize_field(&mut st, &self.f4)?;
        st.serialize_field("timestamp", &self.f5)?;
        st.serialize_field("triggerCondition", &self.f6)?;
        st.serialize_field("isTrigger", &self.f7)?;
        st.serialize_field("triggerPx", &self.f8)?;
        st.serialize_field("children", &self.f9)?;
        st.serialize_field("isPositionTpsl", &self.f10)?;
        st.serialize_field("reduceOnly", &self.f11)?;
        st.serialize_field("orderType", &self.f12)?;
        st.serialize_field("origSz", &self.f13)?;
        k3_serialize_field(&mut st, &self.f14)?;
        k3_serialize_field(&mut st, &self.f15)?;
        st.end()
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam25 {
    f0: K1,
    _p0: [u8; 23],
    f2: K2,
    _p1: [u8; 151],
    f3: K2,
    _p2: [u8; 63],
    f4: K3,
    _p3: [u8; 31],
    f5: K3,
    _p4: [u8; 31],
    f6: K1,
    _p5: [u8; 31],
    f7: K1,
    _p6: [u8; 31],
    f8: K3,
    _p7: [u8; 31],
    f1: K2,
}
impl serde::Serialize for SerStructFam25 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam25", 9)?;
        st.serialize_field("pxs2", &self.f0)?;
        st.serialize_field("err_dur_guard", &self.f1)?;
        st.serialize_field("ror", &self.f2)?;
        st.serialize_field("msoe", &self.f3)?;
        k3_serialize_field(&mut st, &self.f4)?;
        k3_serialize_field(&mut st, &self.f5)?;
        st.serialize_field("pmpo", &self.f6)?;
        st.serialize_field("pmep", &self.f7)?;
        k3_serialize_field(&mut st, &self.f8)?;
        st.end()
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam26 {
    f4: K3,
    _p0: [u8; 23],
    f0: K1,
    _p1: [u8; 31],
    f1: K1,
    _p2: [u8; 31],
    f2: K1,
    _p3: [u8; 7],
    f3: K1,
    _p4: [u8; 7],
    f5: K1,
}
impl serde::Serialize for SerStructFam26 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam26", 6)?;
        st.serialize_field("marginSummary", &self.f0)?;
        st.serialize_field("crossMarginSummary", &self.f1)?;
        st.serialize_field("crossMaintenanceMarginUsed", &self.f2)?;
        st.serialize_field("withdrawable", &self.f3)?;
        k3_serialize_field(&mut st, &self.f4)?;
        st.serialize_field("time", &self.f5)?;
        st.end()
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam27 {
    f1: K2S,
    _p0: [u8; 55],
    f2: K2,
    _p1: [u8; 71],
    f3: K2,
    _p2: [u8; 39],
    f0: K1,
    _p3: [u8; 63],
    f5: K3,
    _p4: [u8; 31],
    f6: K3,
    _p5: [u8; 7],
    f4: K1,
    _p6: [u8; 7],
    f7: K3,
}
impl serde::Serialize for SerStructFam27 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam27", 8)?;
        st.serialize_field("halfs", &self.f0)?;
        st.serialize_field("oid_to_key", &self.f1)?;
        st.serialize_field("cloid_tracker", &self.f2)?;
        st.serialize_field("bod", &self.f3)?;
        st.serialize_field("asset", &self.f4)?;
        k3_serialize_field(&mut st, &self.f5)?;
        k3_serialize_field(&mut st, &self.f6)?;
        k3_serialize_field(&mut st, &self.f7)?;
        st.end()
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam28 {
    f1: K2S,
    _p0: [u8; 55],
    f2: K2,
    _p1: [u8; 71],
    f3: K2,
    _p2: [u8; 39],
    f0: K1,
    _p3: [u8; 63],
    f5: K3,
    _p4: [u8; 31],
    f6: K3,
    _p5: [u8; 7],
    f4: K3,
    _p6: [u8; 7],
    f7: K3,
}
impl serde::Serialize for SerStructFam28 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam28", 8)?;
        st.serialize_field("halfs", &self.f0)?;
        st.serialize_field("oid_to_key", &self.f1)?;
        st.serialize_field("cloid_tracker", &self.f2)?;
        st.serialize_field("bod", &self.f3)?;
        k3_serialize_field(&mut st, &self.f4)?;
        k3_serialize_field(&mut st, &self.f5)?;
        k3_serialize_field(&mut st, &self.f6)?;
        k3_serialize_field(&mut st, &self.f7)?;
        st.end()
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam29 {
    f5: K3,
    _p0: [u8; 31],
    f0: K2,
    _p1: [u8; 7],
    f1: K2,
    _p2: [u8; 7],
    f2: K2,
    _p3: [u8; 7],
    f3: K1,
    _p4: [u8; 7],
    f4: K1,
}
impl serde::Serialize for SerStructFam29 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam29", 6)?;
        st.serialize_field("cumVlm", &self.f0)?;
        st.serialize_field("cumRewardedFeesSinceReferred", &self.f1)?;
        st.serialize_field("cumFeesRewardedToReferrer", &self.f2)?;
        st.serialize_field("timeJoined", &self.f3)?;
        st.serialize_field("user", &self.f4)?;
        k3_serialize_field(&mut st, &self.f5)?;
        st.end()
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam30 {
    f7: K3,
    _p0: [u8; 47],
    f9: K1,
    _p1: [u8; 15],
    f0: K1,
    _p2: [u8; 23],
    f1: K1,
    _p3: [u8; 111],
    f2: K1,
    _p4: [u8; 7],
    f3: K1,
    _p5: [u8; 7],
    f4: K1,
    _p6: [u8; 7],
    f5: K1,
    _p7: [u8; 7],
    f6: K1,
    _p8: [u8; 7],
    f8: K1,
    _p9: [u8; 7],
    f11: K3,
    _p10: [u8; 15],
    f10: K3,
}
impl serde::Serialize for SerStructFam30 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam30", 12)?;
        st.serialize_field("dailyUserVlm", &self.f0)?;
        st.serialize_field("feeSchedule", &self.f1)?;
        st.serialize_field("userCrossRate", &self.f2)?;
        st.serialize_field("userAddRate", &self.f3)?;
        st.serialize_field("userSpotCrossRate", &self.f4)?;
        st.serialize_field("userSpotAddRate", &self.f5)?;
        st.serialize_field("activeReferralDiscount", &self.f6)?;
        k3_serialize_field(&mut st, &self.f7)?;
        st.serialize_field("feeTrialEscrow", &self.f8)?;
        st.serialize_field("nextTrialAvailableTimestamp", &self.f9)?;
        k3_serialize_field(&mut st, &self.f10)?;
        k3_serialize_field(&mut st, &self.f11)?;
        st.end()
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam31 {
    f9: K3,
    _p0: [u8; 23],
    f11: K3,
    _p1: [u8; 31],
    f12: K3,
    _p2: [u8; 31],
    f1: K1,
    _p3: [u8; 7],
    f2: K1,
    _p4: [u8; 7],
    f3: K1,
    _p5: [u8; 7],
    f4: K1,
    _p6: [u8; 7],
    f5: K1,
    _p7: [u8; 7],
    f6: K3,
    _p8: [u8; 15],
    f7: K3,
    _p9: [u8; 7],
    f8: K3,
    _p10: [u8; 7],
    f10: K3,
    _p11: [u8; 23],
    f0: K1,
}
impl serde::Serialize for SerStructFam31 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam31", 13)?;
        st.serialize_field("home_validator", &self.f0)?;
        st.serialize_field("round", &self.f1)?;
        st.serialize_field("last_commit_round", &self.f2)?;
        st.serialize_field("qc_round", &self.f3)?;
        st.serialize_field("execution_round", &self.f4)?;
        st.serialize_field("final_until", &self.f5)?;
        k3_serialize_field(&mut st, &self.f6)?;
        k3_serialize_field(&mut st, &self.f7)?;
        k3_serialize_field(&mut st, &self.f8)?;
        k3_serialize_field(&mut st, &self.f9)?;
        k3_serialize_field(&mut st, &self.f10)?;
        k3_serialize_field(&mut st, &self.f11)?;
        k3_serialize_field(&mut st, &self.f12)?;
        st.end()
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam32 {
    f0: K1,
    _p0: [u8; 23],
    f1: K1,
    _p1: [u8; 23],
    f5: K1,
    _p2: [u8; 31],
    f6: K3,
    _p3: [u8; 31],
    f7: K1,
    _p4: [u8; 31],
    f8: K1,
    _p5: [u8; 31],
    f9: K1,
    _p6: [u8; 31],
    f2: K1,
    _p7: [u8; 19],
    f3: K1,
    _p8: [u8; 20],
    f4: K1,
}
impl serde::Serialize for SerStructFam32 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam32", 10)?;
        st.serialize_field("name", &self.f0)?;
        st.serialize_field("fullName", &self.f1)?;
        st.serialize_field("deployer", &self.f2)?;
        st.serialize_field("oracleUpdater", &self.f3)?;
        st.serialize_field("feeRecipient", &self.f4)?;
        st.serialize_field("assetToStreamingOiCap", &self.f5)?;
        k3_serialize_field(&mut st, &self.f6)?;
        st.serialize_field("assetToFundingMultiplier", &self.f7)?;
        st.serialize_field("assetToFundingInterestRate", &self.f8)?;
        st.serialize_field("assetToFundingClamp", &self.f9)?;
        st.end()
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam33 {
    f4: K1,
    _p0: [u8; 15],
    f6: K1,
    _p1: [u8; 15],
    f7: K1,
    _p2: [u8; 15],
    f8: K3,
    _p3: [u8; 23],
    f0: K1,
    _p4: [u8; 7],
    f1: K1,
    _p5: [u8; 7],
    f2: K1,
    _p6: [u8; 7],
    f3: K1,
    _p7: [u8; 7],
    f5: K1,
    _p8: [u8; 7],
    f9: K1,
}
impl serde::Serialize for SerStructFam33 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam33", 10)?;
        st.serialize_field("funding", &self.f0)?;
        st.serialize_field("openInterest", &self.f1)?;
        st.serialize_field("prevDayPx", &self.f2)?;
        st.serialize_field("dayNtlVlm", &self.f3)?;
        st.serialize_field("premium", &self.f4)?;
        st.serialize_field("oraclePx", &self.f5)?;
        st.serialize_field("markPx", &self.f6)?;
        st.serialize_field("midPx", &self.f7)?;
        k3_serialize_field(&mut st, &self.f8)?;
        st.serialize_field("dayBaseVlm", &self.f9)?;
        st.end()
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam34 {
    f5: K1,
    _p0: [u8; 15],
    f1: K1,
    _p1: [u8; 31],
    f4: K3,
    _p2: [u8; 23],
    f7: K1,
    _p3: [u8; 23],
    f8: K3,
    _p4: [u8; 23],
    f9: K3,
    _p5: [u8; 23],
    f10: K3,
    _p6: [u8; 23],
    f2: K1,
    _p7: [u8; 23],
    f0: K1,
    _p8: [u8; 7],
    f3: K1,
    _p9: [u8; 7],
    f6: K1,
}
impl serde::Serialize for SerStructFam34 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam34", 11)?;
        st.serialize_field("token", &self.f0)?;
        st.serialize_field("spec", &self.f1)?;
        st.serialize_field("fullName", &self.f2)?;
        st.serialize_field("deployerTradingFeeShare", &self.f3)?;
        k3_serialize_field(&mut st, &self.f4)?;
        st.serialize_field("maxSupply", &self.f5)?;
        st.serialize_field("hyperliquidityGenesisBalance", &self.f6)?;
        st.serialize_field("totalGenesisBalanceWei", &self.f7)?;
        k3_serialize_field(&mut st, &self.f8)?;
        k3_serialize_field(&mut st, &self.f9)?;
        k3_serialize_field(&mut st, &self.f10)?;
        st.end()
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam35 {
    f1: K2,
    _p0: [u8; 47],
    f6: K3,
    _p1: [u8; 23],
    f5: K3,
    _p2: [u8; 31],
    f0: K1,
    _p3: [u8; 31],
    f2: K1,
    _p4: [u8; 7],
    f3: K1,
    _p5: [u8; 7],
    f4: K3,
    _p6: [u8; 19],
    f7: K1,
}
impl serde::Serialize for SerStructFam35 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam35", 8)?;
        st.serialize_field("rates", &self.f0)?;
        st.serialize_field("tiers", &self.f1)?;
        st.serialize_field("referral_discount", &self.f2)?;
        st.serialize_field("referrer_keep", &self.f3)?;
        k3_serialize_field(&mut st, &self.f4)?;
        k3_serialize_field(&mut st, &self.f5)?;
        k3_serialize_field(&mut st, &self.f6)?;
        st.serialize_field("weigh_spot_volume_double", &self.f7)?;
        st.end()
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam36 {
    f2: K1,
    _p0: [u8; 15],
    f0: K2,
    _p1: [u8; 15],
    f4: K3,
    _p2: [u8; 7],
    f1: K1,
    _p3: [u8; 7],
    f3: K1,
    _p4: [u8; 7],
    f5: K1,
}
impl serde::Serialize for SerStructFam36 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam36", 6)?;
        st.serialize_field("bucket_guard", &self.f0)?;
        st.serialize_field("start_gas_wei", &self.f1)?;
        st.serialize_field("end_gas_wei", &self.f2)?;
        st.serialize_field("token", &self.f3)?;
        k3_serialize_field(&mut st, &self.f4)?;
        st.serialize_field("min_gas", &self.f5)?;
        st.end()
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam37 {
    f3: K1,
    _p0: [u8; 15],
    f5: K3,
    _p1: [u8; 23],
    f0: K1,
    _p2: [u8; 7],
    f1: K1,
    _p3: [u8; 7],
    f2: K1,
    _p4: [u8; 7],
    f4: K1,
    _p5: [u8; 7],
    f6: K1,
    _p6: [u8; 7],
    f7: K1,
}
impl serde::Serialize for SerStructFam37 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam37", 8)?;
        st.serialize_field("prevDayPx", &self.f0)?;
        st.serialize_field("dayNtlVlm", &self.f1)?;
        st.serialize_field("markPx", &self.f2)?;
        st.serialize_field("midPx", &self.f3)?;
        st.serialize_field("circulatingSupply", &self.f4)?;
        k3_serialize_field(&mut st, &self.f5)?;
        st.serialize_field("totalSupply", &self.f6)?;
        st.serialize_field("dayBaseVlm", &self.f7)?;
        st.end()
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam38 {
    f7: K3,
    _p0: [u8; 143],
    f0: K1,
    _p1: [u8; 23],
    f3: K1,
    _p2: [u8; 7],
    f4: K1,
    _p3: [u8; 7],
    f5: K3,
    _p4: [u8; 31],
    f2: K1,
    _p5: [u8; 11],
    f6: K3,
    _p6: [u8; 1],
    f1: K1,
}
impl serde::Serialize for SerStructFam38 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam38", 8)?;
        st.serialize_field("coin", &self.f0)?;
        st.serialize_field("side", &self.f1)?;
        st.serialize_field("time", &self.f2)?;
        st.serialize_field("px", &self.f3)?;
        st.serialize_field("sz", &self.f4)?;
        k3_serialize_field(&mut st, &self.f5)?;
        k3_serialize_field(&mut st, &self.f6)?;
        k3_serialize_field(&mut st, &self.f7)?;
        st.end()
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam39 {
    f5: K3,
    _p0: [u8; 31],
    f0: K1,
    _p1: [u8; 23],
    f3: K1,
    _p2: [u8; 7],
    f6: K1,
    _p3: [u8; 7],
    f1: K1,
    _p4: [u8; 19],
    f2: K1,
    _p5: [u8; 19],
    f4: K1,
}
impl serde::Serialize for SerStructFam39 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam39", 7)?;
        st.serialize_field("name", &self.f0)?;
        st.serialize_field("vaultAddress", &self.f1)?;
        st.serialize_field("leader", &self.f2)?;
        st.serialize_field("tvl", &self.f3)?;
        st.serialize_field("isClosed", &self.f4)?;
        k3_serialize_field(&mut st, &self.f5)?;
        st.serialize_field("createTimeMillis", &self.f6)?;
        st.end()
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam40 {
    f4: K3,
    _p0: [u8; 47],
    f6: K3,
    _p1: [u8; 23],
    f0: K1,
    _p2: [u8; 7],
    f1: K1,
    _p3: [u8; 7],
    f2: K1,
    _p4: [u8; 7],
    f3: K1,
    _p5: [u8; 7],
    f5: K1,
}
impl serde::Serialize for SerStructFam40 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam40", 7)?;
        st.serialize_field("cross", &self.f0)?;
        st.serialize_field("add", &self.f1)?;
        st.serialize_field("spotCross", &self.f2)?;
        st.serialize_field("spotAdd", &self.f3)?;
        k3_serialize_field(&mut st, &self.f4)?;
        st.serialize_field("referralDiscount", &self.f5)?;
        k3_serialize_field(&mut st, &self.f6)?;
        st.end()
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam41 {
    f1: K1,
    _p0: [u8; 23],
    f2: K1,
    _p1: [u8; 23],
    f0: K1,
    _p2: [u8; 7],
    f3: K1,
    _p3: [u8; 7],
    f4: K3,
    _p4: [u8; 23],
    f5: K1,
}
impl serde::Serialize for SerStructFam41 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam41", 6)?;
        st.serialize_field("question", &self.f0)?;
        st.serialize_field("name", &self.f1)?;
        st.serialize_field("description", &self.f2)?;
        st.serialize_field("fallbackOutcome", &self.f3)?;
        k3_serialize_field(&mut st, &self.f4)?;
        st.serialize_field("settledNamedOutcomes", &self.f5)?;
        st.end()
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam42 {
    f0: K1,
    _p0: [u8; 7],
    f1: K1,
    _p1: [u8; 7],
    f2: K1,
    _p2: [u8; 7],
    f5: K3,
    _p3: [u8; 7],
    f3: K1,
    _p4: [u8; 11],
    f4: K1,
}
impl serde::Serialize for SerStructFam42 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam42", 6)?;
        st.serialize_field("hardfork_version", &self.f0)?;
        st.serialize_field("height", &self.f1)?;
        st.serialize_field("evm_block_num", &self.f2)?;
        st.serialize_field("block_time", &self.f3)?;
        st.serialize_field("begin_block_wall_time", &self.f4)?;
        k3_serialize_field(&mut st, &self.f5)?;
        st.end()
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam43 {
    f4: K3,
    _p0: [u8; 7],
    f0: K1,
    _p1: [u8; 7],
    f1: K1,
    _p2: [u8; 7],
    f2: K1,
    _p3: [u8; 7],
    f3: K1,
    _p4: [u8; 7],
    f5: K1,
}
impl serde::Serialize for SerStructFam43 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam43", 6)?;
        st.serialize_field("total_oi_cap2", &self.f0)?;
        st.serialize_field("oi_sz_cap_per_perp", &self.f1)?;
        st.serialize_field("max_transfer_ntl2", &self.f2)?;
        st.serialize_field("max_under_initial_margin_transfer_ntl2", &self.f3)?;
        k3_serialize_field(&mut st, &self.f4)?;
        st.serialize_field("max_n_users_with_positions", &self.f5)?;
        st.end()
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam44 {
    f5: K3,
    _p0: [u8; 23],
    f2: K1,
    _p1: [u8; 23],
    f1: K1,
    _p2: [u8; 7],
    f4: K1,
    _p3: [u8; 7],
    f0: K1,
    _p4: [u8; 19],
    f3: K1,
}
impl serde::Serialize for SerStructFam44 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam44", 6)?;
        st.serialize_field("user", &self.f0)?;
        st.serialize_field("oid", &self.f1)?;
        st.serialize_field("coin", &self.f2)?;
        st.serialize_field("side", &self.f3)?;
        st.serialize_field("px", &self.f4)?;
        k3_serialize_field(&mut st, &self.f5)?;
        st.end()
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam45 {
    f5: K3,
    _p0: [u8; 167],
    f3: K1,
    _p1: [u8; 55],
    f0: K1,
    _p2: [u8; 11],
    f1: K1,
    _p3: [u8; 19],
    f2: K1,
    _p4: [u8; 32],
    f4: K3,
}
impl serde::Serialize for SerStructFam45 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam45", 6)?;
        st.serialize_field("time", &self.f0)?;
        st.serialize_field("user", &self.f1)?;
        st.serialize_field("hash", &self.f2)?;
        st.serialize_field("builder", &self.f3)?;
        k3_serialize_field(&mut st, &self.f4)?;
        k3_serialize_field(&mut st, &self.f5)?;
        st.end()
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam46 {
    f1: K1,
    _p0: [u8; 23],
    f2: K1,
    _p1: [u8; 7],
    f3: K1,
    _p2: [u8; 7],
    f4: K3,
    _p3: [u8; 15],
    f0: K1,
    _p4: [u8; 11],
    f5: K3,
}
impl serde::Serialize for SerStructFam46 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam46", 6)?;
        st.serialize_field("time", &self.f0)?;
        st.serialize_field("signed_action_bundles", &self.f1)?;
        st.serialize_field("round", &self.f2)?;
        st.serialize_field("parent_round", &self.f3)?;
        k3_serialize_field(&mut st, &self.f4)?;
        k3_serialize_field(&mut st, &self.f5)?;
        st.end()
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam47 {
    f4: K3,
    _p0: [u8; 167],
    f0: K1,
    _p1: [u8; 23],
    f3: K1,
    _p2: [u8; 111],
    f1: K1,
    _p3: [u8; 19],
    f2: K1,
}
impl serde::Serialize for SerStructFam47 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam47", 5)?;
        st.serialize_field("name", &self.f0)?;
        st.serialize_field("subAccountUser", &self.f1)?;
        st.serialize_field("master", &self.f2)?;
        st.serialize_field("clearinghouseState", &self.f3)?;
        k3_serialize_field(&mut st, &self.f4)?;
        st.end()
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam48 {
    f1: K1,
    _p0: [u8; 31],
    f2: K1,
    _p1: [u8; 31],
    f3: K1,
    _p2: [u8; 31],
    f4: K3,
    _p3: [u8; 95],
    f0: K1,
}
impl serde::Serialize for SerStructFam48 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam48", 5)?;
        st.serialize_field("update_class", &self.f0)?;
        st.serialize_field("mark_px_inputs", &self.f1)?;
        st.serialize_field("spot_px_inputs", &self.f2)?;
        st.serialize_field("external_perp_px_inputs", &self.f3)?;
        k3_serialize_field(&mut st, &self.f4)?;
        st.end()
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam49 {
    f0: K1,
    _p0: [u8; 23],
    f2: K1,
    _p1: [u8; 23],
    f3: K1,
    _p2: [u8; 23],
    f4: K3,
    _p3: [u8; 31],
    f1: K1,
}
impl serde::Serialize for SerStructFam49 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam49", 5)?;
        st.serialize_field("id", &self.f0)?;
        st.serialize_field("role", &self.f1)?;
        st.serialize_field("name", &self.f2)?;
        st.serialize_field("description", &self.f3)?;
        k3_serialize_field(&mut st, &self.f4)?;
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
    exercise_ser_json::<SerStructFam0>();
    exercise_ser_json::<SerStructFam1>();
    exercise_ser_json::<SerStructFam2>();
    exercise_ser_json::<SerStructFam3>();
    exercise_ser_json::<SerStructFam4>();
    exercise_ser_json::<SerStructFam5>();
    exercise_ser_json::<SerStructFam6>();
    exercise_ser_json::<SerStructFam7>();
    exercise_ser_json::<SerStructFam8>();
    exercise_ser_json::<SerStructFam9>();
    exercise_ser_json::<SerStructFam10>();
    exercise_ser_json::<SerStructFam11>();
    exercise_ser_json::<SerStructFam12>();
    exercise_ser_json::<SerStructFam13>();
    exercise_ser_json::<SerStructFam14>();
    exercise_ser_json::<SerStructFam15>();
    exercise_ser_json::<SerStructFam16>();
    exercise_ser_json::<SerStructFam17>();
    exercise_ser_json::<SerStructFam18>();
    exercise_ser_json::<SerStructFam19>();
    exercise_ser_json::<SerStructFam20>();
    exercise_ser_json::<SerStructFam21>();
    exercise_ser_json::<SerStructFam22>();
    exercise_ser_json::<SerStructFam23>();
    exercise_ser_json::<SerStructFam24>();
    exercise_ser_json::<SerStructFam25>();
    exercise_ser_json::<SerStructFam26>();
    exercise_ser_json::<SerStructFam27>();
    exercise_ser_json::<SerStructFam28>();
    exercise_ser_json::<SerStructFam29>();
    exercise_ser_json::<SerStructFam30>();
    exercise_ser_json::<SerStructFam31>();
    exercise_ser_json::<SerStructFam32>();
    exercise_ser_json::<SerStructFam33>();
    exercise_ser_json::<SerStructFam34>();
    exercise_ser_json::<SerStructFam35>();
    exercise_ser_json::<SerStructFam36>();
    exercise_ser_json::<SerStructFam37>();
    exercise_ser_json::<SerStructFam38>();
    exercise_ser_json::<SerStructFam39>();
    exercise_ser_json::<SerStructFam40>();
    exercise_ser_json::<SerStructFam41>();
    exercise_ser_json::<SerStructFam42>();
    exercise_ser_json::<SerStructFam43>();
    exercise_ser_json::<SerStructFam44>();
    exercise_ser_json::<SerStructFam45>();
    exercise_ser_json::<SerStructFam46>();
    exercise_ser_json::<SerStructFam47>();
    exercise_ser_json::<SerStructFam48>();
    exercise_ser_json::<SerStructFam49>();
}
