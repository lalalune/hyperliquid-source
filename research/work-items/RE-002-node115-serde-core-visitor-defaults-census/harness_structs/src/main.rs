#![forbid(unsafe_code)]
#![allow(dead_code, non_camel_case_types, non_snake_case)]
use serde::Deserialize;
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
fn touch_e<T: for<'de> Deserialize<'de>>(s: &str, b: &[u8]) {
    let _ = black_box(serde_json::from_str::<T>(black_box(s)));
    let _ = black_box(serde_json::from_slice::<T>(black_box(b)));
    let _ = black_box(rmp_serde::from_slice::<T>(black_box(b)));
}
#[inline(never)]
fn touch_tag<T: for<'de> Deserialize<'de>>(b: &[u8]) {
    let _ = black_box(serde_json::from_slice::<T>(black_box(b)));
    let _ = black_box(rmp_serde::from_slice::<T>(black_box(b)));
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct S0 {
    #[serde(rename = "cancels")] f0: u64,
    #[serde(rename = "f")] f1: u64,
}
#[derive(Deserialize)]
#[serde(tag = "type")]
enum TagS0 { W(S0) }
#[inline(never)] fn run_0(s: &str, b: &[u8]) {
    touch_e::<S0>(s, b);
    touch_tag::<TagS0>(b);
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct S1 {
    #[serde(rename = "orders")] f0: u64,
    #[serde(rename = "grouping")] f1: u64,
    #[serde(rename = "builder")] f2: u64,
}
#[derive(Deserialize)]
#[serde(tag = "type")]
enum TagS1 { W(S1) }
#[inline(never)] fn run_1(s: &str, b: &[u8]) {
    touch_e::<S1>(s, b);
    touch_tag::<TagS1>(b);
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct S2 {
    #[serde(rename = "token")] f0: u64,
    #[serde(rename = "input")] f1: u64,
}
#[derive(Deserialize)]
#[serde(tag = "type")]
enum TagS2 { W(S2) }
#[inline(never)] fn run_2(s: &str, b: &[u8]) {
    touch_e::<S2>(s, b);
    touch_tag::<TagS2>(b);
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct S3 {
    #[serde(rename = "token")] f0: u64,
    #[serde(rename = "role")] f1: u64,
}
#[derive(Deserialize)]
#[serde(tag = "type")]
enum TagS3 { W(S3) }
#[inline(never)] fn run_3(s: &str, b: &[u8]) {
    touch_e::<S3>(s, b);
    touch_tag::<TagS3>(b);
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct S4 {
    #[serde(rename = "D")] f0: u64,
    #[serde(rename = "Q")] f1: u64,
    #[serde(rename = "C")] f2: u64,
    #[serde(rename = "P")] f3: u64,
    #[serde(rename = "G")] f4: u64,
    #[serde(rename = "O")] f5: u64,
    #[serde(rename = "E")] f6: u64,
}
#[derive(Deserialize)]
#[serde(tag = "type")]
enum TagS4 { W(S4) }
#[inline(never)] fn run_4(s: &str, b: &[u8]) {
    touch_e::<S4>(s, b);
    touch_tag::<TagS4>(b);
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct S5 {
    #[serde(rename = "a")] f0: u64,
    #[serde(rename = "b")] f1: u64,
    #[serde(rename = "c")] f2: u64,
    #[serde(rename = "d")] f3: u64,
    #[serde(rename = "e")] f4: u64,
    #[serde(rename = "f")] f5: u64,
    #[serde(rename = "g")] f6: u64,
    #[serde(rename = "h")] f7: u64,
    #[serde(rename = "j")] f8: u64,
    #[serde(rename = "k")] f9: u64,
    #[serde(rename = "l")] f10: u64,
    #[serde(rename = "m")] f11: u64,
    #[serde(rename = "n")] f12: u64,
    #[serde(rename = "o")] f13: u64,
    #[serde(rename = "p")] f14: u64,
    #[serde(rename = "q")] f15: u64,
    #[serde(rename = "r")] f16: u64,
    #[serde(rename = "s")] f17: u64,
    #[serde(rename = "t")] f18: u64,
    #[serde(rename = "u")] f19: u64,
    #[serde(rename = "v")] f20: u64,
    #[serde(rename = "w")] f21: u64,
    #[serde(rename = "x")] f22: u64,
    #[serde(rename = "y")] f23: u64,
    #[serde(rename = "z")] f24: u64,
    #[serde(rename = "A")] f25: u64,
    #[serde(rename = "B")] f26: u64,
    #[serde(rename = "C")] f27: u64,
    #[serde(rename = "D")] f28: u64,
    #[serde(rename = "E")] f29: u64,
    #[serde(rename = "F")] f30: u64,
    #[serde(rename = "G")] f31: u64,
    #[serde(rename = "H")] f32: u64,
    #[serde(rename = "I")] f33: u64,
    #[serde(rename = "J")] f34: u64,
    #[serde(rename = "K")] f35: u64,
    #[serde(rename = "L")] f36: u64,
    #[serde(rename = "M")] f37: u64,
    #[serde(rename = "N")] f38: u64,
    #[serde(rename = "O")] f39: u64,
    #[serde(rename = "P")] f40: u64,
    #[serde(rename = "Q")] f41: u64,
    #[serde(rename = "R")] f42: u64,
    #[serde(rename = "S")] f43: u64,
    #[serde(rename = "T")] f44: u64,
    #[serde(rename = "W")] f45: u64,
    #[serde(rename = "X")] f46: u64,
    #[serde(rename = "Y")] f47: u64,
    #[serde(rename = "Z")] f48: u64,
    #[serde(rename = "aa")] f49: u64,
    #[serde(rename = "bb")] f50: u64,
    #[serde(rename = "cc")] f51: u64,
    #[serde(rename = "dd")] f52: u64,
    #[serde(rename = "ee")] f53: u64,
    #[serde(rename = "ff")] f54: u64,
    #[serde(rename = "gg")] f55: u64,
    #[serde(rename = "hh")] f56: u64,
    #[serde(rename = "ii")] f57: u64,
    #[serde(rename = "jj")] f58: u64,
    #[serde(rename = "kk")] f59: u64,
    #[serde(rename = "mm")] f60: u64,
    #[serde(rename = "nn")] f61: u64,
    #[serde(rename = "oo")] f62: u64,
    #[serde(rename = "pp")] f63: u64,
    #[serde(rename = "qq")] f64: u64,
    #[serde(rename = "rr")] f65: u64,
    #[serde(rename = "ss")] f66: u64,
    #[serde(rename = "tt")] f67: u64,
    #[serde(rename = "uu")] f68: u64,
    #[serde(rename = "vv")] f69: u64,
    #[serde(rename = "ww")] f70: u64,
    #[serde(rename = "xx")] f71: u64,
    #[serde(rename = "yy")] f72: u64,
    #[serde(rename = "zz")] f73: u64,
    #[serde(rename = "AA")] f74: u64,
    #[serde(rename = "BB")] f75: u64,
    #[serde(rename = "CC")] f76: u64,
    #[serde(rename = "DD")] f77: u64,
    #[serde(rename = "EE")] f78: u64,
    #[serde(rename = "FF")] f79: u64,
    #[serde(rename = "HH")] f80: u64,
    #[serde(rename = "II")] f81: u64,
    #[serde(rename = "JJ")] f82: u64,
    #[serde(rename = "KK")] f83: u64,
    #[serde(rename = "LL")] f84: u64,
    #[serde(rename = "OO")] f85: u64,
    #[serde(rename = "PP")] f86: u64,
    #[serde(rename = "QQ")] f87: u64,
    #[serde(rename = "RR")] f88: u64,
    #[serde(rename = "TT")] f89: u64,
    #[serde(rename = "UU")] f90: u64,
    #[serde(rename = "VV")] f91: u64,
    #[serde(rename = "WW")] f92: u64,
    #[serde(rename = "XX")] f93: u64,
    #[serde(rename = "YY")] f94: u64,
    #[serde(rename = "ZZ")] f95: u64,
    #[serde(rename = "aaa")] f96: u64,
    #[serde(rename = "bbb")] f97: u64,
    #[serde(rename = "ccc")] f98: u64,
    #[serde(rename = "fff")] f99: u64,
    #[serde(rename = "ggg")] f100: u64,
    #[serde(rename = "hhh")] f101: u64,
    #[serde(rename = "iii")] f102: u64,
    #[serde(rename = "jjj")] f103: u64,
    #[serde(rename = "kkk")] f104: u64,
    #[serde(rename = "lll")] f105: u64,
    #[serde(rename = "mmm")] f106: u64,
    #[serde(rename = "nnn")] f107: u64,
    #[serde(rename = "ooo")] f108: u64,
    #[serde(rename = "ppp")] f109: u64,
    #[serde(rename = "qqq")] f110: u64,
    #[serde(rename = "rrr")] f111: u64,
    #[serde(rename = "sss")] f112: u64,
    #[serde(rename = "ttt")] f113: u64,
}
#[derive(Deserialize)]
#[serde(tag = "type")]
enum TagS5 { W(S5) }
#[inline(never)] fn run_5(s: &str, b: &[u8]) {
    touch_e::<S5>(s, b);
    touch_tag::<TagS5>(b);
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct S6 {
    #[serde(rename = "register")] f0: u64,
    #[serde(rename = "changeProfile")] f1: u64,
    #[serde(rename = "unregister")] f2: u64,
}
#[derive(Deserialize)]
#[serde(tag = "type")]
enum TagS6 { W(S6) }
#[inline(never)] fn run_6(s: &str, b: &[u8]) {
    touch_e::<S6>(s, b);
    touch_tag::<TagS6>(b);
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct S7 {
    #[serde(rename = "registerToken")] f0: u64,
    #[serde(rename = "registerToken2")] f1: u64,
    #[serde(rename = "userGenesis")] f2: u64,
    #[serde(rename = "genesis")] f3: u64,
    #[serde(rename = "registerSpot")] f4: u64,
    #[serde(rename = "registerHyperliquidity")] f5: u64,
    #[serde(rename = "requestEvmContract")] f6: u64,
    #[serde(rename = "setFullName")] f7: u64,
    #[serde(rename = "setTokenAnnotation")] f8: u64,
    #[serde(rename = "setDeployerTradingFeeShare")] f9: u64,
    #[serde(rename = "setDeployerLabel")] f10: u64,
    #[serde(rename = "enableFreezePrivilege")] f11: u64,
    #[serde(rename = "freezeUser")] f12: u64,
    #[serde(rename = "revokeFreezePrivilege")] f13: u64,
    #[serde(rename = "enableQuoteToken")] f14: u64,
    #[serde(rename = "disableQuoteToken")] f15: u64,
}
#[derive(Deserialize)]
#[serde(tag = "type")]
enum TagS7 { W(S7) }
#[inline(never)] fn run_7(s: &str, b: &[u8]) {
    touch_e::<S7>(s, b);
    touch_tag::<TagS7>(b);
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct S8 {
    #[serde(rename = "u")] f0: u64,
    #[serde(rename = "a")] f1: u64,
}
#[derive(Deserialize)]
#[serde(tag = "type")]
enum TagS8 { W(S8) }
#[inline(never)] fn run_8(s: &str, b: &[u8]) {
    touch_e::<S8>(s, b);
    touch_tag::<TagS8>(b);
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct S9 {
    #[serde(rename = "splitOutcome")] f0: u64,
    #[serde(rename = "mergeOutcome")] f1: u64,
    #[serde(rename = "mergeQuestion")] f2: u64,
    #[serde(rename = "negateOutcome")] f3: u64,
}
#[derive(Deserialize)]
#[serde(tag = "type")]
enum TagS9 { W(S9) }
#[inline(never)] fn run_9(s: &str, b: &[u8]) {
    touch_e::<S9>(s, b);
    touch_tag::<TagS9>(b);
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct S10 {
    #[serde(rename = "t")] f0: u64,
    #[serde(rename = "w")] f1: u64,
}
#[derive(Deserialize)]
#[serde(tag = "type")]
enum TagS10 { W(S10) }
#[inline(never)] fn run_10(s: &str, b: &[u8]) {
    touch_e::<S10>(s, b);
    touch_tag::<TagS10>(b);
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct S11 {
    #[serde(rename = "profile")] f0: u64,
    #[serde(rename = "unjailed")] f1: u64,
    #[serde(rename = "initial_wei")] f2: u64,
}
#[derive(Deserialize)]
#[serde(tag = "type")]
enum TagS11 { W(S11) }
#[inline(never)] fn run_11(s: &str, b: &[u8]) {
    touch_e::<S11>(s, b);
    touch_tag::<TagS11>(b);
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct S12 {
    #[serde(rename = "t")] f0: u64,
    #[serde(rename = "s")] f1: u64,
}
#[derive(Deserialize)]
#[serde(tag = "type")]
enum TagS12 { W(S12) }
#[inline(never)] fn run_12(s: &str, b: &[u8]) {
    touch_e::<S12>(s, b);
    touch_tag::<TagS12>(b);
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct S13 {
    #[serde(rename = "t")] f0: u64,
    #[serde(rename = "p")] f1: u64,
    #[serde(rename = "P")] f2: u64,
    #[serde(rename = "c")] f3: u64,
}
#[derive(Deserialize)]
#[serde(tag = "type")]
enum TagS13 { W(S13) }
#[inline(never)] fn run_13(s: &str, b: &[u8]) {
    touch_e::<S13>(s, b);
    touch_tag::<TagS13>(b);
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct S14 {
    #[serde(rename = "b")] f0: u64,
    #[serde(rename = "f")] f1: u64,
    #[serde(rename = "s")] f2: u64,
}
#[derive(Deserialize)]
#[serde(tag = "type")]
enum TagS14 { W(S14) }
#[inline(never)] fn run_14(s: &str, b: &[u8]) {
    touch_e::<S14>(s, b);
    touch_tag::<TagS14>(b);
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct S15 {
    #[serde(rename = "d")] f0: u64,
    #[serde(rename = "s")] f1: u64,
    #[serde(rename = "i")] f2: u64,
    #[serde(rename = "m")] f3: u64,
}
#[derive(Deserialize)]
#[serde(tag = "type")]
enum TagS15 { W(S15) }
#[inline(never)] fn run_15(s: &str, b: &[u8]) {
    touch_e::<S15>(s, b);
    touch_tag::<TagS15>(b);
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct S16 {
    #[serde(rename = "b")] f0: u64,
    #[serde(rename = "s")] f1: u64,
}
#[derive(Deserialize)]
#[serde(tag = "type")]
enum TagS16 { W(S16) }
#[inline(never)] fn run_16(s: &str, b: &[u8]) {
    touch_e::<S16>(s, b);
    touch_tag::<TagS16>(b);
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct S17 {
    #[serde(rename = "n")] f0: u64,
    #[serde(rename = "p")] f1: u64,
}
#[derive(Deserialize)]
#[serde(tag = "type")]
enum TagS17 { W(S17) }
#[inline(never)] fn run_17(s: &str, b: &[u8]) {
    touch_e::<S17>(s, b);
    touch_tag::<TagS17>(b);
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct S18 {
    #[serde(rename = "n")] f0: u64,
    #[serde(rename = "m")] f1: u64,
}
#[derive(Deserialize)]
#[serde(tag = "type")]
enum TagS18 { W(S18) }
#[inline(never)] fn run_18(s: &str, b: &[u8]) {
    touch_e::<S18>(s, b);
    touch_tag::<TagS18>(b);
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct S19 {
    #[serde(rename = "registerTokensAndStandaloneOutcome")] f0: u64,
    #[serde(rename = "registerTokensAndQuestion")] f1: u64,
    #[serde(rename = "settleOutcome")] f2: u64,
    #[serde(rename = "settleQuestion2")] f3: u64,
    #[serde(rename = "changeOutcomeDescription")] f4: u64,
    #[serde(rename = "registerAndAssociateNamedOutcome")] f5: u64,
    #[serde(rename = "changeQuestionDescription")] f6: u64,
    #[serde(rename = "registerTemplate")] f7: u64,
    #[serde(rename = "registerTemplateGroup")] f8: u64,
    #[serde(rename = "registerStandaloneOutcomeFromTemplate")] f9: u64,
    #[serde(rename = "registerQuestionFromTemplate")] f10: u64,
    #[serde(rename = "registerAndAssociateNamedOutcomeFromTemplate")] f11: u64,
    #[serde(rename = "setSubDeployers")] f12: u64,
}
#[derive(Deserialize)]
#[serde(tag = "type")]
enum TagS19 { W(S19) }
#[inline(never)] fn run_19(s: &str, b: &[u8]) {
    touch_e::<S19>(s, b);
    touch_tag::<TagS19>(b);
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct S20 {
    #[serde(rename = "pmdl")] f0: u64,
    #[serde(rename = "pmln")] f1: u64,
    #[serde(rename = "pmbm")] f2: u64,
    #[serde(rename = "ubgln")] f3: u64,
    #[serde(rename = "ubglm")] f4: u64,
    #[serde(rename = "ubuln")] f5: u64,
    #[serde(rename = "ubulm")] f6: u64,
}
#[derive(Deserialize)]
#[serde(tag = "type")]
enum TagS20 { W(S20) }
#[inline(never)] fn run_20(s: &str, b: &[u8]) {
    touch_e::<S20>(s, b);
    touch_tag::<TagS20>(b);
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct S21 {
    #[serde(rename = "t")] f0: u64,
    #[serde(rename = "l")] f1: u64,
    #[serde(rename = "y")] f2: u64,
    #[serde(rename = "b")] f3: u64,
    #[serde(rename = "s")] f4: u64,
    #[serde(rename = "ub")] f5: u64,
    #[serde(rename = "us")] f6: u64,
    #[serde(rename = "Mp")] f7: u64,
    #[serde(rename = "mp")] f8: u64,
}
#[derive(Deserialize)]
#[serde(tag = "type")]
enum TagS21 { W(S21) }
#[inline(never)] fn run_21(s: &str, b: &[u8]) {
    touch_e::<S21>(s, b);
    touch_tag::<TagS21>(b);
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct S22 {
    #[serde(rename = "usdtUsdcPx")] f0: u64,
    #[serde(rename = "nativePx")] f1: u64,
}
#[derive(Deserialize)]
#[serde(tag = "type")]
enum TagS22 { W(S22) }
#[inline(never)] fn run_22(s: &str, b: &[u8]) {
    touch_e::<S22>(s, b);
    touch_tag::<TagS22>(b);
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct S23 {
    #[serde(rename = "signer")] f0: u64,
    #[serde(rename = "jail_until")] f1: u64,
}
#[derive(Deserialize)]
#[serde(tag = "type")]
enum TagS23 { W(S23) }
#[inline(never)] fn run_23(s: &str, b: &[u8]) {
    touch_e::<S23>(s, b);
    touch_tag::<TagS23>(b);
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct S24 {
    #[serde(rename = "b")] f0: u64,
    #[serde(rename = "c")] f1: u64,
}
#[derive(Deserialize)]
#[serde(tag = "type")]
enum TagS24 { W(S24) }
#[inline(never)] fn run_24(s: &str, b: &[u8]) {
    touch_e::<S24>(s, b);
    touch_tag::<TagS24>(b);
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct S25 {
    #[serde(rename = "registerAsset")] f0: u64,
    #[serde(rename = "setOracle")] f1: u64,
    #[serde(rename = "insertMarginTable")] f2: u64,
    #[serde(rename = "setFeeRecipient")] f3: u64,
    #[serde(rename = "haltTrading")] f4: u64,
    #[serde(rename = "setMarginTableIds")] f5: u64,
    #[serde(rename = "setOpenInterestCaps")] f6: u64,
    #[serde(rename = "setFundingMultipliers")] f7: u64,
    #[serde(rename = "setMarginModes")] f8: u64,
    #[serde(rename = "setDeployerFees")] f9: u64,
    #[serde(rename = "setFeeScale")] f10: u64,
    #[serde(rename = "setFundingInterestRates")] f11: u64,
    #[serde(rename = "disableDex")] f12: u64,
    #[serde(rename = "setPerpAnnotation")] f13: u64,
    #[serde(rename = "migrateDexQuoteToken")] f14: u64,
    #[serde(rename = "setFundingClamps")] f15: u64,
    #[serde(rename = "hip3Star")] f16: u64,
}
#[derive(Deserialize)]
#[serde(tag = "type")]
enum TagS25 { W(S25) }
#[inline(never)] fn run_25(s: &str, b: &[u8]) {
    touch_e::<S25>(s, b);
    touch_tag::<TagS25>(b);
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct S26 {
    #[serde(rename = "disabled")] f0: u64,
    #[serde(rename = "reduceOnly")] f1: u64,
    #[serde(rename = "enabled")] f2: u64,
}
#[derive(Deserialize)]
#[serde(tag = "type")]
enum TagS26 { W(S26) }
#[inline(never)] fn run_26(s: &str, b: &[u8]) {
    touch_e::<S26>(s, b);
    touch_tag::<TagS26>(b);
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct S27 {
    #[serde(rename = "l")] f0: u64,
    #[serde(rename = "L")] f1: u64,
    #[serde(rename = "i")] f2: u64,
    #[serde(rename = "d")] f3: u64,
    #[serde(rename = "b")] f4: u64,
    #[serde(rename = "o")] f5: u64,
}
#[derive(Deserialize)]
#[serde(tag = "type")]
enum TagS27 { W(S27) }
#[inline(never)] fn run_27(s: &str, b: &[u8]) {
    touch_e::<S27>(s, b);
    touch_tag::<TagS27>(b);
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct S28 {
    #[serde(rename = "G")] f0: u64,
    #[serde(rename = "P")] f1: u64,
}
#[derive(Deserialize)]
#[serde(tag = "type")]
enum TagS28 { W(S28) }
#[inline(never)] fn run_28(s: &str, b: &[u8]) {
    touch_e::<S28>(s, b);
    touch_tag::<TagS28>(b);
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct S29 {
    #[serde(rename = "question")] f0: u64,
    #[serde(rename = "namedOutcomeTemplateInstance")] f1: u64,
}
#[derive(Deserialize)]
#[serde(tag = "type")]
enum TagS29 { W(S29) }
#[inline(never)] fn run_29(s: &str, b: &[u8]) {
    touch_e::<S29>(s, b);
    touch_tag::<TagS29>(b);
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct S30 {
    #[serde(rename = "outcome")] f0: u64,
    #[serde(rename = "description")] f1: u64,
}
#[derive(Deserialize)]
#[serde(tag = "type")]
enum TagS30 { W(S30) }
#[inline(never)] fn run_30(s: &str, b: &[u8]) {
    touch_e::<S30>(s, b);
    touch_tag::<TagS30>(b);
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct S31 {
    #[serde(rename = "question")] f0: u64,
    #[serde(rename = "args")] f1: u64,
}
#[derive(Deserialize)]
#[serde(tag = "type")]
enum TagS31 { W(S31) }
#[inline(never)] fn run_31(s: &str, b: &[u8]) {
    touch_e::<S31>(s, b);
    touch_tag::<TagS31>(b);
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct S32 {
    #[serde(rename = "question")] f0: u64,
    #[serde(rename = "description")] f1: u64,
}
#[derive(Deserialize)]
#[serde(tag = "type")]
enum TagS32 { W(S32) }
#[inline(never)] fn run_32(s: &str, b: &[u8]) {
    touch_e::<S32>(s, b);
    touch_tag::<TagS32>(b);
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct S33 {
    #[serde(rename = "questionTemplateInstance")] f0: u64,
    #[serde(rename = "namedOutcomeTemplateInstances")] f1: u64,
}
#[derive(Deserialize)]
#[serde(tag = "type")]
enum TagS33 { W(S33) }
#[inline(never)] fn run_33(s: &str, b: &[u8]) {
    touch_e::<S33>(s, b);
    touch_tag::<TagS33>(b);
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct S34 {
    #[serde(rename = "modifyApproval")] f0: u64,
    #[serde(rename = "modifyBackstopLiquidatorApproval")] f1: u64,
    #[serde(rename = "setReduceOnly")] f2: u64,
    #[serde(rename = "cancel")] f3: u64,
    #[serde(rename = "cancelAll")] f4: u64,
    #[serde(rename = "order")] f5: u64,
    #[serde(rename = "sendAsset")] f6: u64,
    #[serde(rename = "setOracle")] f7: u64,
}
#[derive(Deserialize)]
#[serde(tag = "type")]
enum TagS34 { W(S34) }
#[inline(never)] fn run_34(s: &str, b: &[u8]) {
    touch_e::<S34>(s, b);
    touch_tag::<TagS34>(b);
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct S35 {
    #[serde(rename = "normal")] f0: u64,
    #[serde(rename = "child")] f1: u64,
    #[serde(rename = "parent")] f2: u64,
}
#[derive(Deserialize)]
#[serde(tag = "type")]
enum TagS35 { W(S35) }
#[inline(never)] fn run_35(s: &str, b: &[u8]) {
    touch_e::<S35>(s, b);
    touch_tag::<TagS35>(b);
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct S36 {
    #[serde(rename = "id")] f0: u64,
    #[serde(rename = "role")] f1: u64,
    #[serde(rename = "nameAndDescription")] f2: u64,
    #[serde(rename = "keywordToHint")] f3: u64,
}
#[derive(Deserialize)]
#[serde(tag = "type")]
enum TagS36 { W(S36) }
#[inline(never)] fn run_36(s: &str, b: &[u8]) {
    touch_e::<S36>(s, b);
    touch_tag::<TagS36>(b);
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct S37 {
    #[serde(rename = "quoteToken")] f0: u64,
    #[serde(rename = "nameAndDescription")] f1: u64,
    #[serde(rename = "sideNames")] f2: u64,
}
#[derive(Deserialize)]
#[serde(tag = "type")]
enum TagS37 { W(S37) }
#[inline(never)] fn run_37(s: &str, b: &[u8]) {
    touch_e::<S37>(s, b);
    touch_tag::<TagS37>(b);
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct S38 {
    #[serde(rename = "id")] f0: u64,
    #[serde(rename = "keywordToValue")] f1: u64,
    #[serde(rename = "deployerFeeScale")] f2: u64,
}
#[derive(Deserialize)]
#[serde(tag = "type")]
enum TagS38 { W(S38) }
#[inline(never)] fn run_38(s: &str, b: &[u8]) {
    touch_e::<S38>(s, b);
    touch_tag::<TagS38>(b);
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct S39 {
    #[serde(rename = "outcome")] f0: u64,
    #[serde(rename = "settleFraction")] f1: u64,
    #[serde(rename = "details")] f2: u64,
    #[serde(rename = "nameAndDescription")] f3: u64,
    #[serde(rename = "sideNames")] f4: u64,
}
#[derive(Deserialize)]
#[serde(tag = "type")]
enum TagS39 { W(S39) }
#[inline(never)] fn run_39(s: &str, b: &[u8]) {
    touch_e::<S39>(s, b);
    touch_tag::<TagS39>(b);
}
fn main() {
    let s = black_box("{}");
    let b = black_box(b"{}".as_slice());
    run_0(s, b);
    run_1(s, b);
    run_2(s, b);
    run_3(s, b);
    run_4(s, b);
    run_5(s, b);
    run_6(s, b);
    run_7(s, b);
    run_8(s, b);
    run_9(s, b);
    run_10(s, b);
    run_11(s, b);
    run_12(s, b);
    run_13(s, b);
    run_14(s, b);
    run_15(s, b);
    run_16(s, b);
    run_17(s, b);
    run_18(s, b);
    run_19(s, b);
    run_20(s, b);
    run_21(s, b);
    run_22(s, b);
    run_23(s, b);
    run_24(s, b);
    run_25(s, b);
    run_26(s, b);
    run_27(s, b);
    run_28(s, b);
    run_29(s, b);
    run_30(s, b);
    run_31(s, b);
    run_32(s, b);
    run_33(s, b);
    run_34(s, b);
    run_35(s, b);
    run_36(s, b);
    run_37(s, b);
    run_38(s, b);
    run_39(s, b);
}
