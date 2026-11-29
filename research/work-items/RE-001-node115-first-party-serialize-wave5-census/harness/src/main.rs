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
#[inline(never)]
fn k3_end<S: serde::ser::SerializeStruct>(st: S) -> Result<S::Ok, S::Error> {
    st.end()
}

#[repr(C)]
#[derive(Debug)]
struct SerStructFam0 {
    f0: K2,
    _p0: [u8; 71],
    f1: K1,
    _p1: [u8; 23],
    f3: K1,
    _p2: [u8; 31],
    f2: K1,
    _p3: [u8; 7],
    f4: K3,
    _p4: [u8; 7],
    f5: K3,
}
impl serde::Serialize for SerStructFam0 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam0", 6)?;
        st.serialize_field("tracker", &self.f0)?;
        st.serialize_field("qrs", &self.f1)?;
        st.serialize_field("highest_quorum_height", &self.f2)?;
        st.serialize_field("htm", &self.f3)?;
        k3_serialize_field(&mut st, &self.f4)?;
        k3_serialize_field(&mut st, &self.f5)?;
        k3_end(core::hint::black_box(st))
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam1 {
    f0: K2,
    _p0: [u8; 31],
    f1: K2,
}
impl serde::Serialize for SerStructFam1 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam1", 2)?;
        st.serialize_field("wei", &self.f0)?;
        st.serialize_field("user", &self.f1)?;
        st.end()
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam2 {
    f0: K1,
    _p0: [u8; 23],
    f2: K1,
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
impl serde::Serialize for SerStructFam2 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam2", 9)?;
        st.serialize_field("pxs2", &self.f0)?;
        st.serialize_field("err_dur_guard", &self.f1)?;
        st.serialize_field("ror", &self.f2)?;
        st.serialize_field("msoe", &self.f3)?;
        k3_serialize_field(&mut st, &self.f4)?;
        k3_serialize_field(&mut st, &self.f5)?;
        st.serialize_field("pmpo", &self.f6)?;
        st.serialize_field("pmep", &self.f7)?;
        k3_serialize_field(&mut st, &self.f8)?;
        k3_end(core::hint::black_box(st))
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam3 {
    f0: K2S,
    _p0: [u8; 71],
    f1: K2S,
    _p1: [u8; 71],
    f2: K2S,
    _p2: [u8; 71],
    f3: K1,
    _p3: [u8; 31],
    f4: K3,
}
impl serde::Serialize for SerStructFam3 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam3", 5)?;
        st.serialize_field("sots", &self.f0)?;
        st.serialize_field("sotq", &self.f1)?;
        st.serialize_field("sqts", &self.f2)?;
        st.serialize_field("sqp", &self.f3)?;
        k3_serialize_field(&mut st, &self.f4)?;
        k3_end(core::hint::black_box(st))
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam4 {
    f0: K2,
    _p0: [u8; 95],
    f1: K2,
    _p1: [u8; 231],
    f2: K2,
    _p2: [u8; 431],
    f8: K3,
    _p3: [u8; 31],
    f10: K1,
    _p4: [u8; 31],
    f15: K1,
    _p5: [u8; 31],
    f16: K1,
    _p6: [u8; 31],
    f17: K3,
    _p7: [u8; 303],
    f3: K1,
    _p8: [u8; 7],
    f4: K1,
    _p9: [u8; 7],
    f6: K1,
    _p10: [u8; 7],
    f7: K1,
    _p11: [u8; 7],
    f9: K1,
    _p12: [u8; 23],
    f14: K3,
    _p13: [u8; 7],
    f18: K1,
    _p14: [u8; 7],
    f12: K1,
    _p15: [u8; 11],
    f13: K1,
    _p16: [u8; 11],
    f5: K1,
    f11: K1,
}
impl serde::Serialize for SerStructFam4 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam4", 19)?;
        st.serialize_field("meta", &self.f0)?;
        st.serialize_field("user_states", &self.f1)?;
        st.serialize_field("oracle", &self.f2)?;
        st.serialize_field("total_net_deposit", &self.f3)?;
        st.serialize_field("total_non_bridge_deposit", &self.f4)?;
        st.serialize_field("perform_auto_deleveraging", &self.f5)?;
        st.serialize_field("adl_shortfall_remaining", &self.f6)?;
        st.serialize_field("bridge2_withdraw_fee", &self.f7)?;
        k3_serialize_field(&mut st, &self.f8)?;
        st.serialize_field("halted_assets", &self.f9)?;
        st.serialize_field("override_max_signed_distances_from_oracle", &self.f10)?;
        st.serialize_field("max_withdraw_leverage", &self.f11)?;
        st.serialize_field("last_set_global_time", &self.f12)?;
        st.serialize_field("lnsgt", &self.f13)?;
        k3_serialize_field(&mut st, &self.f14)?;
        st.serialize_field("isolated_external", &self.f15)?;
        st.serialize_field("isolated_oracle", &self.f16)?;
        k3_serialize_field(&mut st, &self.f17)?;
        st.serialize_field("znfn", &self.f18)?;
        k3_end(core::hint::black_box(st))
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam5 {
    f0: K2,
    _p0: [u8; 6975],
    f1: K2,
    _p1: [u8; 887],
    f13: K1,
    _p2: [u8; 15],
    f2: K2,
    _p3: [u8; 943],
    f3: K2,
    _p4: [u8; 943],
    f5: K3,
    _p5: [u8; 23],
    f6: K3,
    _p6: [u8; 23],
    f12: K3,
    _p7: [u8; 31],
    f9: K1,
    _p8: [u8; 31],
    f8: K3,
    _p9: [u8; 23],
    f11: K3,
    _p10: [u8; 31],
    f4: K1,
    f7: K1,
    f10: K1,
    f14: K1,
}
impl serde::Serialize for SerStructFam5 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam5", 15)?;
        st.serialize_field("state2", &self.f0)?;
        st.serialize_field("latest_block2", &self.f1)?;
        st.serialize_field("small_block_context", &self.f2)?;
        st.serialize_field("big_block_context", &self.f3)?;
        st.serialize_field("is_initialized", &self.f4)?;
        k3_serialize_field(&mut st, &self.f5)?;
        k3_serialize_field(&mut st, &self.f6)?;
        st.serialize_field("l1_transfers_enabled", &self.f7)?;
        k3_serialize_field(&mut st, &self.f8)?;
        st.serialize_field("put", &self.f9)?;
        st.serialize_field("ul", &self.f10)?;
        k3_serialize_field(&mut st, &self.f11)?;
        k3_serialize_field(&mut st, &self.f12)?;
        st.serialize_field("mrb", &self.f13)?;
        st.serialize_field("dt", &self.f14)?;
        k3_end(core::hint::black_box(st))
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam6 {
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
    f5: K3,
    f16: K3,
}
impl serde::Serialize for SerStructFam6 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam6", 17)?;
        st.serialize_field("ctx", &self.f0)?;
        st.serialize_field("cls", &self.f1)?;
        st.serialize_field("scl", &self.f2)?;
        st.serialize_field("ftr", &self.f3)?;
        k3_serialize_field(&mut st, &self.f4)?;
        k3_serialize_field(&mut st, &self.f5)?;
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
        k3_end(core::hint::black_box(st))
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam7 {
    f1: K2,
    _p0: [u8; 887],
    f13: K3,
    _p1: [u8; 15],
    f2: K2,
    _p2: [u8; 943],
    f3: K2,
    _p3: [u8; 943],
    f5: K3,
    _p4: [u8; 23],
    f6: K3,
    _p5: [u8; 23],
    f12: K3,
    _p6: [u8; 31],
    f0: K2,
    _p7: [u8; 31],
    f9: K3,
    _p8: [u8; 31],
    f8: K3,
    _p9: [u8; 23],
    f11: K1,
    _p10: [u8; 31],
    f4: K1,
    f7: K1,
    f10: K1,
    f14: K1,
}
impl serde::Serialize for SerStructFam7 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam7", 15)?;
        st.serialize_field("state2", &self.f0)?;
        st.serialize_field("latest_block2", &self.f1)?;
        st.serialize_field("small_block_context", &self.f2)?;
        st.serialize_field("big_block_context", &self.f3)?;
        st.serialize_field("is_initialized", &self.f4)?;
        k3_serialize_field(&mut st, &self.f5)?;
        k3_serialize_field(&mut st, &self.f6)?;
        st.serialize_field("l1_transfers_enabled", &self.f7)?;
        k3_serialize_field(&mut st, &self.f8)?;
        k3_serialize_field(&mut st, &self.f9)?;
        st.serialize_field("ul", &self.f10)?;
        st.serialize_field("ub", &self.f11)?;
        k3_serialize_field(&mut st, &self.f12)?;
        k3_serialize_field(&mut st, &self.f13)?;
        st.serialize_field("dt", &self.f14)?;
        k3_end(core::hint::black_box(st))
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam8 {
    f0: K2,
    _p0: [u8; 6975],
    f1: K2,
    _p1: [u8; 887],
    f13: K3,
    _p2: [u8; 15],
    f2: K2,
    _p3: [u8; 943],
    f3: K2,
    _p4: [u8; 943],
    f5: K3,
    _p5: [u8; 23],
    f6: K3,
    _p6: [u8; 23],
    f12: K3,
    _p7: [u8; 31],
    f9: K3,
    _p8: [u8; 31],
    f8: K3,
    _p9: [u8; 23],
    f11: K3,
    _p10: [u8; 31],
    f4: K1,
    f7: K1,
    f10: K1,
    f14: K1,
}
impl serde::Serialize for SerStructFam8 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam8", 15)?;
        st.serialize_field("state2", &self.f0)?;
        st.serialize_field("latest_block2", &self.f1)?;
        st.serialize_field("small_block_context", &self.f2)?;
        st.serialize_field("big_block_context", &self.f3)?;
        st.serialize_field("is_initialized", &self.f4)?;
        k3_serialize_field(&mut st, &self.f5)?;
        k3_serialize_field(&mut st, &self.f6)?;
        st.serialize_field("l1_transfers_enabled", &self.f7)?;
        k3_serialize_field(&mut st, &self.f8)?;
        k3_serialize_field(&mut st, &self.f9)?;
        st.serialize_field("ul", &self.f10)?;
        k3_serialize_field(&mut st, &self.f11)?;
        k3_serialize_field(&mut st, &self.f12)?;
        k3_serialize_field(&mut st, &self.f13)?;
        st.serialize_field("dt", &self.f14)?;
        k3_end(core::hint::black_box(st))
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam9 {
    f0: K1,
    _p0: [u8; 31],
    f2: K2,
    _p1: [u8; 47],
    f4: K1,
    _p2: [u8; 7],
    f1: K1,
    _p3: [u8; 7],
    f3: K1,
    _p4: [u8; 7],
    f5: K3,
}
impl serde::Serialize for SerStructFam9 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam9", 6)?;
        st.serialize_field("epoch_states", &self.f0)?;
        st.serialize_field("active_epoch", &self.f1)?;
        st.serialize_field("cur_epoch_state", &self.f2)?;
        st.serialize_field("cur_epoch", &self.f3)?;
        st.serialize_field("epoch_duration_seconds", &self.f4)?;
        k3_serialize_field(&mut st, &self.f5)?;
        k3_end(core::hint::black_box(st))
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam10 {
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
    f16: K1,
    _p17: [u8; 23],
    f3: K1,
    f6: K1,
    f13: K1,
}
impl serde::Serialize for SerStructFam10 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam10", 21)?;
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
        st.serialize_field("utd", &self.f16)?;
        k3_serialize_field(&mut st, &self.f17)?;
        k3_serialize_field(&mut st, &self.f18)?;
        k3_serialize_field(&mut st, &self.f19)?;
        k3_serialize_field(&mut st, &self.f20)?;
        k3_end(core::hint::black_box(st))
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam11 {
    f14: K3,
    _p0: [u8; 23],
    f0: K2,
    _p1: [u8; 71],
    f2: K1,
    _p2: [u8; 31],
    f6: K3,
    _p3: [u8; 55],
    f7: K3,
    _p4: [u8; 55],
    f9: K3,
    _p5: [u8; 55],
    f10: K3,
    _p6: [u8; 55],
    f1: K1,
    _p7: [u8; 31],
    f4: K3,
    _p8: [u8; 31],
    f8: K3,
    _p9: [u8; 31],
    f3: K2,
    _p10: [u8; 7],
    f11: K1,
    _p11: [u8; 7],
    f12: K1,
    _p12: [u8; 7],
    f5: K1,
    _p13: [u8; 11],
    f13: K1,
}
impl serde::Serialize for SerStructFam11 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam11", 15)?;
        st.serialize_field("eth_id_to_deposit_votes", &self.f0)?;
        st.serialize_field("finished_deposits_data", &self.f1)?;
        st.serialize_field("dvp", &self.f2)?;
        st.serialize_field("dvpd", &self.f3)?;
        k3_serialize_field(&mut st, &self.f4)?;
        st.serialize_field("lfd", &self.f5)?;
        k3_serialize_field(&mut st, &self.f6)?;
        k3_serialize_field(&mut st, &self.f7)?;
        k3_serialize_field(&mut st, &self.f8)?;
        k3_serialize_field(&mut st, &self.f9)?;
        k3_serialize_field(&mut st, &self.f10)?;
        st.serialize_field("bal", &self.f11)?;
        st.serialize_field("last_pruned_deposit_block_number", &self.f12)?;
        st.serialize_field("oaw", &self.f13)?;
        k3_serialize_field(&mut st, &self.f14)?;
        k3_end(core::hint::black_box(st))
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam12 {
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
impl serde::Serialize for SerStructFam12 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam12", 14)?;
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
        k3_end(core::hint::black_box(st))
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam13 {
    f0: K2,
    _p0: [u8; 175],
    f2: K1,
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
    f7: K3,
    _p8: [u8; 7],
    f9: K1,
}
impl serde::Serialize for SerStructFam13 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam13", 10)?;
        st.serialize_field("fee_schedule", &self.f0)?;
        st.serialize_field("unrewarded_users", &self.f1)?;
        st.serialize_field("user_states", &self.f2)?;
        st.serialize_field("referrer_states", &self.f3)?;
        k3_serialize_field(&mut st, &self.f4)?;
        st.serialize_field("referral_bucket_millis", &self.f5)?;
        k3_serialize_field(&mut st, &self.f6)?;
        k3_serialize_field(&mut st, &self.f7)?;
        k3_serialize_field(&mut st, &self.f8)?;
        st.serialize_field("trials_disabled", &self.f9)?;
        k3_end(core::hint::black_box(st))
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam14 {
    f1: K2S,
    _p0: [u8; 71],
    f6: K1,
    _p1: [u8; 71],
    f7: K1,
    _p2: [u8; 71],
    f8: K1,
    _p3: [u8; 71],
    f0: K1,
    _p4: [u8; 31],
    f2: K1,
    _p5: [u8; 7],
    f3: K1,
    _p6: [u8; 7],
    f4: K1,
    _p7: [u8; 23],
    f5: K1,
}
impl serde::Serialize for SerStructFam14 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam14", 9)?;
        st.serialize_field("asset_to_premiums", &self.f0)?;
        st.serialize_field("override_impact_usd", &self.f1)?;
        st.serialize_field("default_clamp", &self.f2)?;
        st.serialize_field("default_impact_usd", &self.f3)?;
        st.serialize_field("hl_only_perps", &self.f4)?;
        st.serialize_field("use_binance_formula", &self.f5)?;
        st.serialize_field("perp_to_funding_multiplier", &self.f6)?;
        st.serialize_field("perp_to_funding_interest_rate", &self.f7)?;
        st.serialize_field("perp_to_funding_clamp", &self.f8)?;
        k3_end(core::hint::black_box(st))
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam15 {
    f1: K2,
    _p0: [u8; 7],
    f0: K1,
}
impl serde::Serialize for SerStructFam15 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam15", 2)?;
        st.serialize_field("dry_run", &self.f0)?;
        st.serialize_field("latency_ema_jail_threshold", &self.f1)?;
        st.end()
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam16 {
    f1: K1,
    _p0: [u8; 71],
    f6: K1,
    _p1: [u8; 71],
    f7: K1,
    _p2: [u8; 71],
    f8: K1,
    _p3: [u8; 71],
    f0: K1,
    _p4: [u8; 31],
    f2: K1,
    _p5: [u8; 7],
    f3: K1,
    _p6: [u8; 7],
    f4: K1,
    _p7: [u8; 23],
    f5: K1,
}
impl serde::Serialize for SerStructFam16 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam16", 9)?;
        st.serialize_field("asset_to_premiums", &self.f0)?;
        st.serialize_field("override_impact_usd", &self.f1)?;
        st.serialize_field("default_clamp", &self.f2)?;
        st.serialize_field("default_impact_usd", &self.f3)?;
        st.serialize_field("hl_only_perps", &self.f4)?;
        st.serialize_field("use_binance_formula", &self.f5)?;
        st.serialize_field("perp_to_funding_multiplier", &self.f6)?;
        st.serialize_field("perp_to_funding_interest_rate", &self.f7)?;
        st.serialize_field("perp_to_funding_clamp", &self.f8)?;
        k3_end(core::hint::black_box(st))
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam17 {
    f0: K1,
    _p0: [u8; 71],
    f1: K1,
    _p1: [u8; 71],
    f2: K1,
    _p2: [u8; 71],
    f3: K1,
    _p3: [u8; 71],
    f4: K3,
}
impl serde::Serialize for SerStructFam17 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam17", 5)?;
        st.serialize_field("user_to_main_agent", &self.f0)?;
        st.serialize_field("user_to_extra_agents", &self.f1)?;
        st.serialize_field("agent_to_user", &self.f2)?;
        st.serialize_field("address_to_nonce_set", &self.f3)?;
        k3_serialize_field(&mut st, &self.f4)?;
        k3_end(core::hint::black_box(st))
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam18 {
    f0: K1,
    _p0: [u8; 71],
    f1: K1,
    _p1: [u8; 71],
    f2: K1,
    _p2: [u8; 71],
    f3: K1,
    _p3: [u8; 31],
    f4: K3,
}
impl serde::Serialize for SerStructFam18 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam18", 5)?;
        st.serialize_field("sots", &self.f0)?;
        st.serialize_field("sotq", &self.f1)?;
        st.serialize_field("sqts", &self.f2)?;
        st.serialize_field("sqp", &self.f3)?;
        k3_serialize_field(&mut st, &self.f4)?;
        k3_end(core::hint::black_box(st))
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
fn exercise_collect_str(n: u64) {
    use serde_json::ser::PrettyFormatter;
    let mut v64: Vec<u64> = Vec::new();
    v64.push(n);
    let _ = core::hint::black_box(v64);
    let c = CollectStrTrigger(n);
    pin_ser::<CollectStrTrigger, &mut serde_json::Serializer<&mut Vec<u8>>>();
    pin_ser::<CollectStrTrigger, &mut serde_json::Serializer<Vec<u8>>>();
    pin_ser::<CollectStrTrigger, &mut serde_json::Serializer<&mut Vec<u8>, PrettyFormatter<'_>>>();
    pin_ser::<CollectStrTrigger, &mut serde_json::Serializer<Vec<u8>, PrettyFormatter<'_>>>();
    let _ = core::hint::black_box(serde_json::to_vec(&c));
    let _ = core::hint::black_box(serde_json::to_vec_pretty(&c));
}

#[inline(never)]
fn exercise_ser<T: serde::Serialize>() {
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
    exercise_collect_str(n as u64);
    exercise_ser::<SerStructFam0>();
    exercise_ser::<SerStructFam1>();
    exercise_ser::<SerStructFam2>();
    exercise_ser::<SerStructFam3>();
    exercise_ser::<SerStructFam4>();
    exercise_ser::<SerStructFam5>();
    exercise_ser::<SerStructFam6>();
    exercise_ser::<SerStructFam7>();
    exercise_ser::<SerStructFam8>();
    exercise_ser::<SerStructFam9>();
    exercise_ser::<SerStructFam10>();
    exercise_ser::<SerStructFam11>();
    exercise_ser::<SerStructFam12>();
    exercise_ser::<SerStructFam13>();
    exercise_ser::<SerStructFam14>();
    exercise_ser::<SerStructFam15>();
    exercise_ser::<SerStructFam16>();
    exercise_ser::<SerStructFam17>();
    exercise_ser::<SerStructFam18>();
}
