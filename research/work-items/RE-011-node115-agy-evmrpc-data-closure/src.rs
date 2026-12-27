#![crate_type = "lib"]
#![no_std]
#![allow(dead_code, non_upper_case_globals)]

//! Clean-room Rust 1.95.0 data-closure definitions for `evm-rpc` on node #115.
//! Compiled with `rustc --edition=2021 --target x86_64-unknown-linux-gnu -C opt-level=3 --emit=obj`.

use core::fmt::Arguments;

const fn jt_entry(fn_va: u64, block_off: u64, jt_va: u64) -> i32 {
    ((fn_va + block_off) as i64 - jt_va as i64) as i32
}

// --- 1. Native core::fmt::format_args! templates (.rodata.str1.1) ---
#[no_mangle]
pub fn fmt_433a74(a0: &usize, sink: fn(Arguments<'_>)) {
    sink(format_args!("query exceeds max addresses or topics per position {}", a0));
}
#[no_mangle]
pub fn fmt_4378e9(a0: &usize, sink: fn(Arguments<'_>)) {
    sink(format_args!("hyperliquid evm {}", a0));
}
#[no_mangle]
pub fn fmt_4401e1(a0: &usize, sink: fn(Arguments<'_>)) {
    sink(format_args!("API error: {}", a0));
}
#[no_mangle]
pub fn fmt_446c22(a0: &usize, a1: &usize, a2: &usize, sink: fn(Arguments<'_>)) {
    sink(format_args!("[error] {} @@ [lock_ordering_violations: {}] n_occurrences={}\n", a0, a1, a2));
}
#[no_mangle]
pub fn fmt_449bd4(a0: &usize, sink: fn(Arguments<'_>)) {
    sink(format_args!("Unexpected error (code={})", a0));
}
#[no_mangle]
pub fn fmt_449dde(a0: &usize, sink: fn(Arguments<'_>)) {
    sink(format_args!("{} BlockReader::range_query_inclusive", a0));
}

// --- 2. NUL-terminated .rodata.str1.1 source-filename C-strings ---
#[used]
#[no_mangle]
pub static CSTR_4349eb: [u8; 23] = *b"evm_rpc/src/evm_rpc.rs\0";
#[used]
#[no_mangle]
pub static CSTR_43583d: [u8; 78] = *b"/home/ubuntu/hl/code_Mainnet/z_vendor/jsonrpsee-core/src/server/rpc_module.rs\0";
#[used]
#[no_mangle]
pub static CSTR_4421f2: [u8; 46] = *b"z_forks/reth-rpc-eth-types/src/fee_history.rs\0";
#[used]
#[no_mangle]
pub static CSTR_444dae: [u8; 29] = *b"evm_rpc/src/method_router.rs\0";

// --- 3. Non-NUL .rodata UTF-8 string literals ---
#[used]
#[no_mangle]
pub static STR_450610: [u8; 16] = *b"BlockNumberOrTag";
#[used]
#[no_mangle]
pub static STR_453cf0: [u8; 16] = *b"Method not found";
#[used]
#[no_mangle]
pub static STR_459e40: [u8; 4] = *b"B256";
#[used]
#[no_mangle]
pub static STR_47c3c3: [u8; 5] = *b"bytes";
#[used]
#[no_mangle]
pub static STR_47c3c8: [u8; 5] = *b"Bytes";
#[used]
#[no_mangle]
pub static STR_47e529: [u8; 6] = *b"result";
#[used]
#[no_mangle]
pub static STR_47e52f: [u8; 30] = *b"max_concurrent_expensive_calls";
#[used]
#[no_mangle]
pub static STR_47e54d: [u8; 25] = *b"expensive_call_time_limit";
#[used]
#[no_mangle]
pub static STR_47e566: [u8; 29] = *b"max_concurrent_get_logs_calls";
#[used]
#[no_mangle]
pub static STR_47e583: [u8; 19] = *b"get_logs_time_limit";
#[used]
#[no_mangle]
pub static STR_47e5b2: [u8; 5] = *b"bytes";
#[used]
#[no_mangle]
pub static STR_4806e7: [u8; 22] = *b"eth_sendRawTransaction";
#[used]
#[no_mangle]
pub static STR_480774: [u8; 37] = *b"struct variant JsonRpcResult::Success";
#[used]
#[no_mangle]
pub static STR_48089c: [u8; 18] = *b"Missing request IP";
#[used]
#[no_mangle]
pub static STR_4808ae: [u8; 12] = *b"rate limited";
#[used]
#[no_mangle]
pub static STR_480c41: [u8; 61] = *b"data did not match any variant of untagged enum JsonRpcResult";
#[used]
#[no_mangle]
pub static STR_480c7e: [u8; 27] = *b"Unable to send transaction.";
#[used]
#[no_mangle]
pub static STR_480c99: [u8; 29] = *b"Invalid transaction response.";
#[used]
#[no_mangle]
pub static STR_480eda: [u8; 14] = *b"evm_rpc_config";
#[used]
#[no_mangle]
pub static STR_5d66fa: [u8; 15] = *b"state_overrides";
#[used]
#[no_mangle]
pub static STR_5d6709: [u8; 15] = *b"block_overrides";
#[used]
#[no_mangle]
pub static STR_5d6718: [u8; 35] = *b"struct ParamsObject with 4 elements";
#[used]
#[no_mangle]
pub static STR_5eb259: [u8; 19] = *b"system_txs_by_block";
#[used]
#[no_mangle]
pub static STR_60204f: [u8; 29] = *b"unexpected rayon thread index";
#[used]
#[no_mangle]
pub static STR_60206c: [u8; 24] = *b"lock ordering violations";
#[used]
#[no_mangle]
pub static STR_602084: [u8; 14] = *b"recursive lock";
#[used]
#[no_mangle]
pub static STR_6023c9: [u8; 10] = *b"is present";
#[used]
#[no_mangle]
pub static STR_6025cf: [u8; 11] = *b"net_version";
#[used]
#[no_mangle]
pub static STR_6025da: [u8; 18] = *b"web3_clientVersion";
#[used]
#[no_mangle]
pub static STR_6025ec: [u8; 21] = *b"eth_latestBlockNumber";
#[used]
#[no_mangle]
pub static STR_602cca: [u8; 20] = *b"eth_transactionCount";
#[used]
#[no_mangle]
pub static STR_602cde: [u8; 11] = *b"eth_balance";
#[used]
#[no_mangle]
pub static STR_616787: [u8; 11] = *b"Parse error";
#[used]
#[no_mangle]
pub static STR_616792: [u8; 15] = *b"Invalid request";
#[used]
#[no_mangle]
pub static STR_61735c: [u8; 7] = *b"Address";
#[used]
#[no_mangle]
pub static STR_617d83: [u8; 7] = *b"request";
#[used]
#[no_mangle]
pub static STR_617e88: [u8; 12] = *b"Content-Type";
#[used]
#[no_mangle]
pub static STR_617ea6: [u8; 5] = *b"index";
#[used]
#[no_mangle]
pub static STR_617eb9: [u8; 7] = *b"address";
#[used]
#[no_mangle]
pub static STR_617ec0: [u8; 15] = *b"block_overrides";
#[used]
#[no_mangle]
pub static STR_617ecf: [u8; 33] = *b"Option < Box < BlockOverrides > >";
#[used]
#[no_mangle]
pub static STR_617ef0: [u8; 15] = *b"state_overrides";
#[used]
#[no_mangle]
pub static STR_617eff: [u8; 24] = *b"Option < StateOverride >";
#[used]
#[no_mangle]
pub static STR_617f17: [u8; 18] = *b"TransactionRequest";
#[used]
#[no_mangle]
pub static STR_617f29: [u8; 6] = *b"number";
#[used]
#[no_mangle]
pub static STR_617f6e: [u8; 3] = *b"U64";
#[used]
#[no_mangle]
pub static STR_617f71: [u8; 14] = *b"state_override";
#[used]
#[no_mangle]
pub static STR_617f7f: [u8; 5] = *b"Index";
#[used]
#[no_mangle]
pub static STR_617f84: [u8; 6] = *b"filter";
#[used]
#[no_mangle]
pub static STR_617f8a: [u8; 6] = *b"Filter";
#[used]
#[no_mangle]
pub static STR_617f90: [u8; 7] = *b"BlockId";

// --- 4. Typed .rodata numeric / SIMD / lookup-table constants ---
#[used]
#[no_mangle]
pub static CONST_4566e0: u128 = 4;
#[used]
#[no_mangle]
pub static CONST_4590b0: f64 = 786432.0;
#[used]
#[no_mangle]
pub static CONST_480cd4: [u32; 3] = [40001, 40003, 40004];
#[used]
#[no_mangle]
pub static CONST_603028: [u64; 6] = [17, 19, 18, 20, 21, 17];

// --- 5. LLVM relative jump tables (.rodata) ---
#[used]
#[no_mangle]
pub static JT_47c1a0: [i32; 4] = [jt_entry(0x16b3dd0, 64, 0x47c1a0), jt_entry(0x16b3dd0, 1901, 0x47c1a0), jt_entry(0x16b3dd0, 1888, 0x47c1a0), jt_entry(0x16b3dd0, 260, 0x47c1a0)];
#[used]
#[no_mangle]
pub static JT_47c1b0: [i32; 4] = [jt_entry(0x16b3dd0, 288, 0x47c1b0), jt_entry(0x16b3dd0, 1929, 0x47c1b0), jt_entry(0x16b3dd0, 1914, 0x47c1b0), jt_entry(0x16b3dd0, 459, 0x47c1b0)];
#[used]
#[no_mangle]
pub static JT_47dd9c: [i32; 22] = [jt_entry(0x16fdba0, 588, 0x47dd9c), jt_entry(0x16fdba0, 606, 0x47dd9c), jt_entry(0x16fdba0, 552, 0x47dd9c), jt_entry(0x16fdba0, 577, 0x47dd9c), jt_entry(0x16fdba0, 529, 0x47dd9c), jt_entry(0x16fdba0, 625, 0x47dd9c), jt_entry(0x16fdba0, 646, 0x47dd9c), jt_entry(0x16fdba0, 582, 0x47dd9c), jt_entry(0x16fdba0, 674, 0x47dd9c), jt_entry(0x16fdba0, 541, 0x47dd9c), jt_entry(0x16fdba0, 653, 0x47dd9c), jt_entry(0x16fdba0, 492, 0x47dd9c), jt_entry(0x16fdba0, 535, 0x47dd9c), jt_entry(0x16fdba0, 632, 0x47dd9c), jt_entry(0x16fdba0, 486, 0x47dd9c), jt_entry(0x16fdba0, 558, 0x47dd9c), jt_entry(0x16fdba0, 411, 0x47dd9c), jt_entry(0x16fdba0, 411, 0x47dd9c), jt_entry(0x16fdba0, 703, 0x47dd9c), jt_entry(0x16fdba0, 713, 0x47dd9c), jt_entry(0x16fdba0, 693, 0x47dd9c), jt_entry(0x16fdba0, 36, 0x47dd9c)];
#[used]
#[no_mangle]
pub static JT_47ddf4: [i32; 15] = [jt_entry(0x16fdba0, 135, 0x47ddf4), jt_entry(0x16fdba0, 972, 0x47ddf4), jt_entry(0x16fdba0, 972, 0x47ddf4), jt_entry(0x16fdba0, 78, 0x47ddf4), jt_entry(0x16fdba0, 972, 0x47ddf4), jt_entry(0x16fdba0, 972, 0x47ddf4), jt_entry(0x16fdba0, 972, 0x47ddf4), jt_entry(0x16fdba0, 972, 0x47ddf4), jt_entry(0x16fdba0, 972, 0x47ddf4), jt_entry(0x16fdba0, 972, 0x47ddf4), jt_entry(0x16fdba0, 972, 0x47ddf4), jt_entry(0x16fdba0, 223, 0x47ddf4), jt_entry(0x16fdba0, 144, 0x47ddf4), jt_entry(0x16fdba0, 175, 0x47ddf4), jt_entry(0x16fdba0, 157, 0x47ddf4)];
#[used]
#[no_mangle]
pub static JT_47e1c0: [i32; 36] = [jt_entry(0x17041e0, 305, 0x47e1c0), jt_entry(0x17041e0, 305, 0x47e1c0), jt_entry(0x17041e0, 305, 0x47e1c0), jt_entry(0x17041e0, 165, 0x47e1c0), jt_entry(0x17041e0, 305, 0x47e1c0), jt_entry(0x17041e0, 305, 0x47e1c0), jt_entry(0x17041e0, 305, 0x47e1c0), jt_entry(0x17041e0, 305, 0x47e1c0), jt_entry(0x17041e0, 305, 0x47e1c0), jt_entry(0x17041e0, 305, 0x47e1c0), jt_entry(0x17041e0, 305, 0x47e1c0), jt_entry(0x17041e0, 305, 0x47e1c0), jt_entry(0x17041e0, 305, 0x47e1c0), jt_entry(0x17041e0, 305, 0x47e1c0), jt_entry(0x17041e0, 305, 0x47e1c0), jt_entry(0x17041e0, 151, 0x47e1c0), jt_entry(0x17041e0, 305, 0x47e1c0), jt_entry(0x17041e0, 305, 0x47e1c0), jt_entry(0x17041e0, 305, 0x47e1c0), jt_entry(0x17041e0, 305, 0x47e1c0), jt_entry(0x17041e0, 305, 0x47e1c0), jt_entry(0x17041e0, 66, 0x47e1c0), jt_entry(0x17041e0, 305, 0x47e1c0), jt_entry(0x17041e0, 305, 0x47e1c0), jt_entry(0x17041e0, 305, 0x47e1c0), jt_entry(0x17041e0, 305, 0x47e1c0), jt_entry(0x17041e0, 305, 0x47e1c0), jt_entry(0x17041e0, 66, 0x47e1c0), jt_entry(0x17041e0, 305, 0x47e1c0), jt_entry(0x17041e0, 66, 0x47e1c0), jt_entry(0x17041e0, 66, 0x47e1c0), jt_entry(0x17041e0, 107, 0x47e1c0), jt_entry(0x17041e0, 305, 0x47e1c0), jt_entry(0x17041e0, 305, 0x47e1c0), jt_entry(0x17041e0, 223, 0x47e1c0), jt_entry(0x17041e0, 305, 0x47e1c0)];
#[used]
#[no_mangle]
pub static JT_47e2fc: [i32; 4] = [jt_entry(0x1705060, 50, 0x47e2fc), jt_entry(0x1705060, 150, 0x47e2fc), jt_entry(0x1705060, 124, 0x47e2fc), jt_entry(0x1705060, 131, 0x47e2fc)];
#[used]
#[no_mangle]
pub static JT_47e3e0: [i32; 12] = [jt_entry(0x17080e0, 816, 0x47e3e0), jt_entry(0x17080e0, 656, 0x47e3e0), jt_entry(0x17080e0, 656, 0x47e3e0), jt_entry(0x17080e0, 656, 0x47e3e0), jt_entry(0x17080e0, 656, 0x47e3e0), jt_entry(0x17080e0, 656, 0x47e3e0), jt_entry(0x17080e0, 953, 0x47e3e0), jt_entry(0x17080e0, 656, 0x47e3e0), jt_entry(0x17080e0, 656, 0x47e3e0), jt_entry(0x17080e0, 656, 0x47e3e0), jt_entry(0x17080e0, 596, 0x47e3e0), jt_entry(0x17080e0, 1090, 0x47e3e0)];
#[used]
#[no_mangle]
pub static JT_5d1ca4: [i32; 5] = [jt_entry(0x1f82690, 568, 0x5d1ca4), jt_entry(0x1f82690, 990, 0x5d1ca4), jt_entry(0x1f82690, 1412, 0x5d1ca4), jt_entry(0x1f82690, 1212, 0x5d1ca4), jt_entry(0x1f82690, 688, 0x5d1ca4)];
#[used]
#[no_mangle]
pub static JT_5ea740: [i32; 6] = [jt_entry(0x232df90, 37, 0x5ea740), jt_entry(0x232df90, 37, 0x5ea740), jt_entry(0x232df90, 37, 0x5ea740), jt_entry(0x232df90, 83, 0x5ea740), jt_entry(0x232df90, 91, 0x5ea740), jt_entry(0x232df90, 86, 0x5ea740)];
#[used]
#[no_mangle]
pub static JT_5ea758: [i32; 5] = [jt_entry(0x232dff0, 559, 0x5ea758), jt_entry(0x232dff0, 632, 0x5ea758), jt_entry(0x232dff0, 614, 0x5ea758), jt_entry(0x232dff0, 585, 0x5ea758), jt_entry(0x232dff0, 577, 0x5ea758)];
#[used]
#[no_mangle]
pub static JT_5ea76c: [i32; 5] = [jt_entry(0x232dff0, 1206, 0x5ea76c), jt_entry(0x232dff0, 1462, 0x5ea76c), jt_entry(0x232dff0, 1288, 0x5ea76c), jt_entry(0x232dff0, 1329, 0x5ea76c), jt_entry(0x232dff0, 1247, 0x5ea76c)];
#[used]
#[no_mangle]
pub static JT_601294: [i32; 4] = [jt_entry(0x2a0b970, 58, 0x601294), jt_entry(0x2a0b970, 1245, 0x601294), jt_entry(0x2a0b970, 1232, 0x601294), jt_entry(0x2a0b970, 182, 0x601294)];
#[used]
#[no_mangle]
pub static JT_601410: [i32; 4] = [jt_entry(0x2a1fd20, 59, 0x601410), jt_entry(0x2a1fd20, 6853, 0x601410), jt_entry(0x2a1fd20, 6840, 0x601410), jt_entry(0x2a1fd20, 187, 0x601410)];
#[used]
#[no_mangle]
pub static JT_601420: [i32; 4] = [jt_entry(0x2a1fd20, 230, 0x601420), jt_entry(0x2a1fd20, 6881, 0x601420), jt_entry(0x2a1fd20, 6866, 0x601420), jt_entry(0x2a1fd20, 738, 0x601420)];
#[used]
#[no_mangle]
pub static JT_601430: [i32; 4] = [jt_entry(0x2a1fd20, 781, 0x601430), jt_entry(0x2a1fd20, 6911, 0x601430), jt_entry(0x2a1fd20, 6896, 0x601430), jt_entry(0x2a1fd20, 846, 0x601430)];
#[used]
#[no_mangle]
pub static JT_601440: [i32; 4] = [jt_entry(0x2a225c0, 50, 0x601440), jt_entry(0x2a225c0, 3000, 0x601440), jt_entry(0x2a225c0, 2987, 0x601440), jt_entry(0x2a225c0, 312, 0x601440)];
#[used]
#[no_mangle]
pub static JT_601450: [i32; 5] = [jt_entry(0x2a225c0, 357, 0x601450), jt_entry(0x2a225c0, 3033, 0x601450), jt_entry(0x2a225c0, 3013, 0x601450), jt_entry(0x2a225c0, 701, 0x601450), jt_entry(0x2a225c0, 711, 0x601450)];
#[used]
#[no_mangle]
pub static JT_601464: [i32; 4] = [jt_entry(0x2a225c0, 758, 0x601464), jt_entry(0x2a225c0, 3068, 0x601464), jt_entry(0x2a225c0, 3053, 0x601464), jt_entry(0x2a225c0, 1084, 0x601464)];
#[used]
#[no_mangle]
pub static JT_601494: [i32; 4] = [jt_entry(0x2a238e0, 61, 0x601494), jt_entry(0x2a238e0, 3236, 0x601494), jt_entry(0x2a238e0, 3223, 0x601494), jt_entry(0x2a238e0, 318, 0x601494)];
#[used]
#[no_mangle]
pub static JT_6014a4: [i32; 4] = [jt_entry(0x2a238e0, 348, 0x6014a4), jt_entry(0x2a238e0, 3268, 0x6014a4), jt_entry(0x2a238e0, 3249, 0x6014a4), jt_entry(0x2a238e0, 371, 0x6014a4)];
#[used]
#[no_mangle]
pub static JT_6014b4: [i32; 6] = [jt_entry(0x2a238e0, 1015, 0x6014b4), jt_entry(0x2a238e0, 1015, 0x6014b4), jt_entry(0x2a238e0, 1015, 0x6014b4), jt_entry(0x2a238e0, 894, 0x6014b4), jt_entry(0x2a238e0, 1649, 0x6014b4), jt_entry(0x2a238e0, 1012, 0x6014b4)];
#[used]
#[no_mangle]
pub static JT_6014cc: [i32; 4] = [jt_entry(0x2a24880, 46, 0x6014cc), jt_entry(0x2a24880, 740, 0x6014cc), jt_entry(0x2a24880, 727, 0x6014cc), jt_entry(0x2a24880, 569, 0x6014cc)];
#[used]
#[no_mangle]
pub static JT_6014dc: [i32; 4] = [jt_entry(0x2a267a0, 46, 0x6014dc), jt_entry(0x2a267a0, 1264, 0x6014dc), jt_entry(0x2a267a0, 1251, 0x6014dc), jt_entry(0x2a267a0, 310, 0x6014dc)];
#[used]
#[no_mangle]
pub static JT_6014ec: [i32; 4] = [jt_entry(0x2a267a0, 347, 0x6014ec), jt_entry(0x2a267a0, 1292, 0x6014ec), jt_entry(0x2a267a0, 1277, 0x6014ec), jt_entry(0x2a267a0, 963, 0x6014ec)];
#[used]
#[no_mangle]
pub static JT_6014fc: [i32; 4] = [jt_entry(0x2a26d40, 61, 0x6014fc), jt_entry(0x2a26d40, 4451, 0x6014fc), jt_entry(0x2a26d40, 4438, 0x6014fc), jt_entry(0x2a26d40, 329, 0x6014fc)];
#[used]
#[no_mangle]
pub static JT_60150c: [i32; 4] = [jt_entry(0x2a26d40, 359, 0x60150c), jt_entry(0x2a26d40, 4479, 0x60150c), jt_entry(0x2a26d40, 4464, 0x60150c), jt_entry(0x2a26d40, 376, 0x60150c)];
#[used]
#[no_mangle]
pub static JT_60151c: [i32; 4] = [jt_entry(0x2a26d40, 413, 0x60151c), jt_entry(0x2a26d40, 4530, 0x60151c), jt_entry(0x2a26d40, 4510, 0x60151c), jt_entry(0x2a26d40, 1120, 0x60151c)];
#[used]
#[no_mangle]
pub static JT_60158c: [i32; 4] = [jt_entry(0x2a29760, 46, 0x60158c), jt_entry(0x2a29760, 1305, 0x60158c), jt_entry(0x2a29760, 1292, 0x60158c), jt_entry(0x2a29760, 316, 0x60158c)];
#[used]
#[no_mangle]
pub static JT_60159c: [i32; 4] = [jt_entry(0x2a29760, 353, 0x60159c), jt_entry(0x2a29760, 1333, 0x60159c), jt_entry(0x2a29760, 1318, 0x60159c), jt_entry(0x2a29760, 1004, 0x60159c)];
#[used]
#[no_mangle]
pub static JT_6015bc: [i32; 4] = [jt_entry(0x2a2a0e0, 53, 0x6015bc), jt_entry(0x2a2a0e0, 5151, 0x6015bc), jt_entry(0x2a2a0e0, 5138, 0x6015bc), jt_entry(0x2a2a0e0, 344, 0x6015bc)];
#[used]
#[no_mangle]
pub static JT_6015cc: [i32; 5] = [jt_entry(0x2a2a0e0, 389, 0x6015cc), jt_entry(0x2a2a0e0, 5184, 0x6015cc), jt_entry(0x2a2a0e0, 5164, 0x6015cc), jt_entry(0x2a2a0e0, 716, 0x6015cc), jt_entry(0x2a2a0e0, 726, 0x6015cc)];
#[used]
#[no_mangle]
pub static JT_6015e0: [i32; 4] = [jt_entry(0x2a2a0e0, 776, 0x6015e0), jt_entry(0x2a2a0e0, 5224, 0x6015e0), jt_entry(0x2a2a0e0, 5204, 0x6015e0), jt_entry(0x2a2a0e0, 807, 0x6015e0)];
#[used]
#[no_mangle]
pub static JT_6015f0: [i32; 4] = [jt_entry(0x2a2cb70, 64, 0x6015f0), jt_entry(0x2a2cb70, 3500, 0x6015f0), jt_entry(0x2a2cb70, 3487, 0x6015f0), jt_entry(0x2a2cb70, 346, 0x6015f0)];
#[used]
#[no_mangle]
pub static JT_601600: [i32; 5] = [jt_entry(0x2a2cb70, 403, 0x601600), jt_entry(0x2a2cb70, 3513, 0x601600), jt_entry(0x2a2cb70, 3531, 0x601600), jt_entry(0x2a2cb70, 2461, 0x601600), jt_entry(0x2a2cb70, 4273, 0x601600)];
#[used]
#[no_mangle]
pub static JT_6045c4: [i32; 4] = [jt_entry(0x2b215d0, 115, 0x6045c4), jt_entry(0x2b215d0, 1088, 0x6045c4), jt_entry(0x2b215d0, 1105, 0x6045c4), jt_entry(0x2b215d0, 1059, 0x6045c4)];
#[used]
#[no_mangle]
pub static JT_6045d4: [i32; 4] = [jt_entry(0x2b215d0, 1105, 0x6045d4), jt_entry(0x2b215d0, 1985, 0x6045d4), jt_entry(0x2b215d0, 1059, 0x6045d4), jt_entry(0x2b215d0, 1088, 0x6045d4)];
#[used]
#[no_mangle]
pub static JT_6048b4: [i32; 4] = [jt_entry(0x2b29f80, 115, 0x6048b4), jt_entry(0x2b29f80, 1485, 0x6048b4), jt_entry(0x2b29f80, 1502, 0x6048b4), jt_entry(0x2b29f80, 1456, 0x6048b4)];
#[used]
#[no_mangle]
pub static JT_6048c4: [i32; 4] = [jt_entry(0x2b29f80, 1502, 0x6048c4), jt_entry(0x2b29f80, 1915, 0x6048c4), jt_entry(0x2b29f80, 1456, 0x6048c4), jt_entry(0x2b29f80, 1485, 0x6048c4)];
#[used]
#[no_mangle]
pub static JT_60fa68: [i32; 4] = [jt_entry(0x2d04540, 76, 0x60fa68), jt_entry(0x2d04540, 2253, 0x60fa68), jt_entry(0x2d04540, 2240, 0x60fa68), jt_entry(0x2d04540, 197, 0x60fa68)];
#[used]
#[no_mangle]
pub static JT_60fa78: [i32; 4] = [jt_entry(0x2d04540, 231, 0x60fa78), jt_entry(0x2d04540, 2281, 0x60fa78), jt_entry(0x2d04540, 2266, 0x60fa78), jt_entry(0x2d04540, 254, 0x60fa78)];
#[used]
#[no_mangle]
pub static JT_60faa8: [i32; 4] = [jt_entry(0x2d058b0, 73, 0x60faa8), jt_entry(0x2d058b0, 2100, 0x60faa8), jt_entry(0x2d058b0, 2087, 0x60faa8), jt_entry(0x2d058b0, 193, 0x60faa8)];
#[used]
#[no_mangle]
pub static JT_60fab8: [i32; 4] = [jt_entry(0x2d058b0, 227, 0x60fab8), jt_entry(0x2d058b0, 2131, 0x60fab8), jt_entry(0x2d058b0, 2113, 0x60fab8), jt_entry(0x2d058b0, 249, 0x60fab8)];
#[used]
#[no_mangle]
pub static JT_60fac8: [i32; 4] = [jt_entry(0x2d062f0, 48, 0x60fac8), jt_entry(0x2d062f0, 2626, 0x60fac8), jt_entry(0x2d062f0, 2613, 0x60fac8), jt_entry(0x2d062f0, 223, 0x60fac8)];
#[used]
#[no_mangle]
pub static JT_60fad8: [i32; 4] = [jt_entry(0x2d062f0, 251, 0x60fad8), jt_entry(0x2d062f0, 2654, 0x60fad8), jt_entry(0x2d062f0, 2639, 0x60fad8), jt_entry(0x2d062f0, 597, 0x60fad8)];
#[used]
#[no_mangle]
pub static JT_60fae8: [i32; 4] = [jt_entry(0x2d06f90, 48, 0x60fae8), jt_entry(0x2d06f90, 2974, 0x60fae8), jt_entry(0x2d06f90, 2961, 0x60fae8), jt_entry(0x2d06f90, 170, 0x60fae8)];
#[used]
#[no_mangle]
pub static JT_60faf8: [i32; 4] = [jt_entry(0x2d06f90, 209, 0x60faf8), jt_entry(0x2d06f90, 3020, 0x60faf8), jt_entry(0x2d06f90, 3005, 0x60faf8), jt_entry(0x2d06f90, 224, 0x60faf8)];
#[used]
#[no_mangle]
pub static JT_60fb08: [i32; 4] = [jt_entry(0x2d07e10, 61, 0x60fb08), jt_entry(0x2d07e10, 1963, 0x60fb08), jt_entry(0x2d07e10, 1950, 0x60fb08), jt_entry(0x2d07e10, 182, 0x60fb08)];
#[used]
#[no_mangle]
pub static JT_60fb18: [i32; 4] = [jt_entry(0x2d07e10, 221, 0x60fb18), jt_entry(0x2d07e10, 1991, 0x60fb18), jt_entry(0x2d07e10, 1976, 0x60fb18), jt_entry(0x2d07e10, 244, 0x60fb18)];
#[used]
#[no_mangle]
pub static JT_60fb28: [i32; 4] = [jt_entry(0x2d087e0, 51, 0x60fb28), jt_entry(0x2d087e0, 3720, 0x60fb28), jt_entry(0x2d087e0, 3707, 0x60fb28), jt_entry(0x2d087e0, 235, 0x60fb28)];
#[used]
#[no_mangle]
pub static JT_60fb38: [i32; 4] = [jt_entry(0x2d087e0, 268, 0x60fb38), jt_entry(0x2d087e0, 3748, 0x60fb38), jt_entry(0x2d087e0, 3733, 0x60fb38), jt_entry(0x2d087e0, 639, 0x60fb38)];
#[used]
#[no_mangle]
pub static JT_60fb88: [i32; 4] = [jt_entry(0x2d0ab90, 61, 0x60fb88), jt_entry(0x2d0ab90, 2047, 0x60fb88), jt_entry(0x2d0ab90, 2034, 0x60fb88), jt_entry(0x2d0ab90, 181, 0x60fb88)];
#[used]
#[no_mangle]
pub static JT_60fb98: [i32; 4] = [jt_entry(0x2d0ab90, 215, 0x60fb98), jt_entry(0x2d0ab90, 2075, 0x60fb98), jt_entry(0x2d0ab90, 2060, 0x60fb98), jt_entry(0x2d0ab90, 237, 0x60fb98)];
#[used]
#[no_mangle]
pub static JT_6163e8: [i32; 4] = [jt_entry(0x2e38640, 49, 0x6163e8), jt_entry(0x2e38640, 2975, 0x6163e8), jt_entry(0x2e38640, 2962, 0x6163e8), jt_entry(0x2e38640, 191, 0x6163e8)];
#[used]
#[no_mangle]
pub static JT_6163f8: [i32; 7] = [jt_entry(0x2e3cb60, 49, 0x6163f8), jt_entry(0x2e3cb60, 5628, 0x6163f8), jt_entry(0x2e3cb60, 5615, 0x6163f8), jt_entry(0x2e3cb60, 329, 0x6163f8), jt_entry(0x2e3cb60, 393, 0x6163f8), jt_entry(0x2e3cb60, 310, 0x6163f8), jt_entry(0x2e3cb60, 258, 0x6163f8)];
#[used]
#[no_mangle]
pub static JT_616414: [i32; 5] = [jt_entry(0x2e3cb60, 305, 0x616414), jt_entry(0x2e3cb60, 5740, 0x616414), jt_entry(0x2e3cb60, 5722, 0x616414), jt_entry(0x2e3cb60, 1761, 0x616414), jt_entry(0x2e3cb60, 1831, 0x616414)];
#[used]
#[no_mangle]
pub static JT_616428: [i32; 4] = [jt_entry(0x2e3cb60, 1808, 0x616428), jt_entry(0x2e3cb60, 5776, 0x616428), jt_entry(0x2e3cb60, 5758, 0x616428), jt_entry(0x2e3cb60, 1875, 0x616428)];

// --- 6. .data.rel.ro structs, panic Locations, &str slices, and vtables ---
pub type RelFn = unsafe extern "C" fn();

extern "C" {
    fn EXT_4339cb();
    fn EXT_43583d();
    fn EXT_4421f2();
    fn EXT_450150();
    fn EXT_480eda();
    fn EXT_5d6718();
    fn EXT_16e5e20();
    fn EXT_16e66c0();
    fn EXT_16eee50();
    fn EXT_174c750();
    fn EXT_174c790();
    fn EXT_17574e0();
    fn EXT_1757990();
    fn EXT_242f010();
    fn EXT_2ce1c60();
    fn EXT_2ce1c80();
    fn EXT_2ce1c90();
    fn EXT_2ce1d80();
    fn EXT_2cfe4c0();
    fn EXT_2cfe6a0();
    fn EXT_2cfe810();
    fn EXT_2dee600();
    fn EXT_2df6920();
    fn EXT_2dfdaf0();
    fn EXT_2e370c0();
    fn EXT_2e4dac0();
}

#[repr(C)]
pub struct Relro_6409170 {
    pub f0: RelFn,
    pub f1: u64,
    pub f2: u64,
}
#[used]
#[no_mangle]
pub static RELRO_6409170: Relro_6409170 = Relro_6409170 {
    f0: EXT_43583d,
    f1: 0x4d,
    f2: 0x120000027a,
};

#[repr(C)]
pub struct Relro_640b5d0 {
    pub f0: RelFn,
    pub f1: u64,
    pub f2: u64,
    pub f3: RelFn,
    pub f4: RelFn,
    pub f5: RelFn,
}
#[used]
#[no_mangle]
pub static RELRO_640b5d0: Relro_640b5d0 = Relro_640b5d0 {
    f0: EXT_16e66c0,
    f1: 0x18,
    f2: 0x8,
    f3: EXT_16e5e20,
    f4: EXT_16eee50,
    f5: EXT_16eee50,
};

#[repr(C)]
pub struct Relro_640b600 {
    pub f0: RelFn,
    pub f1: u64,
    pub f2: u64,
    pub f3: u64,
}
#[used]
#[no_mangle]
pub static RELRO_640b600: Relro_640b600 = Relro_640b600 {
    f0: EXT_450150,
    f1: 0x0,
    f2: 0x0,
    f3: 0x0,
};

#[repr(C)]
pub struct Relro_640c180 {
    pub f0: u64,
    pub f1: u64,
    pub f2: u64,
    pub f3: RelFn,
}
#[used]
#[no_mangle]
pub static RELRO_640c180: Relro_640c180 = Relro_640c180 {
    f0: 0x0,
    f1: 0x0,
    f2: 0x1,
    f3: EXT_174c790,
};

#[repr(C)]
pub struct Relro_640e8c8 {
    pub f0: u64,
    pub f1: u64,
    pub f2: u64,
    pub f3: RelFn,
}
#[used]
#[no_mangle]
pub static RELRO_640e8c8: Relro_640e8c8 = Relro_640e8c8 {
    f0: 0x0,
    f1: 0x0,
    f2: 0x1,
    f3: EXT_174c750,
};

#[repr(C)]
pub struct Relro_640f288 {
    pub f0: u64,
    pub f1: u64,
    pub f2: u64,
    pub f3: RelFn,
    pub f4: RelFn,
}
#[used]
#[no_mangle]
pub static RELRO_640f288: Relro_640f288 = Relro_640f288 {
    f0: 0x0,
    f1: 0x8,
    f2: 0x8,
    f3: EXT_1757990,
    f4: EXT_17574e0,
};

#[repr(C)]
pub struct Relro_640f800 {
    pub f0: RelFn,
    pub f1: u64,
}
#[used]
#[no_mangle]
pub static RELRO_640f800: Relro_640f800 = Relro_640f800 {
    f0: EXT_480eda,
    f1: 0xe,
};

#[repr(C)]
pub struct Relro_64229d8 {
    pub f0: RelFn,
    pub f1: u64,
}
#[used]
#[no_mangle]
pub static RELRO_64229d8: Relro_64229d8 = Relro_64229d8 {
    f0: EXT_5d6718,
    f1: 0x23,
};

#[repr(C)]
pub struct Relro_6430508 {
    pub f0: RelFn,
    pub f1: u64,
    pub f2: u64,
}
#[used]
#[no_mangle]
pub static RELRO_6430508: Relro_6430508 = Relro_6430508 {
    f0: EXT_4339cb,
    f1: 0x3b,
    f2: 0xf00000020,
};

#[repr(C)]
pub struct Relro_6430520 {
    pub f0: RelFn,
    pub f1: u64,
    pub f2: u64,
    pub f3: RelFn,
    pub f4: RelFn,
    pub f5: RelFn,
    pub f6: RelFn,
}
#[used]
#[no_mangle]
pub static RELRO_6430520: Relro_6430520 = Relro_6430520 {
    f0: EXT_242f010,
    f1: 0x18,
    f2: 0x8,
    f3: EXT_2ce1c90,
    f4: EXT_2ce1c80,
    f5: EXT_2ce1c60,
    f6: EXT_2ce1d80,
};

#[repr(C)]
pub struct Relro_64438e0 {
    pub f0: RelFn,
    pub f1: u64,
    pub f2: u64,
}
#[used]
#[no_mangle]
pub static RELRO_64438e0: Relro_64438e0 = Relro_64438e0 {
    f0: EXT_4421f2,
    f1: 0x2d,
    f2: 0x2b00000046,
};

#[repr(C)]
pub struct Relro_64438f8 {
    pub f0: RelFn,
    pub f1: u64,
    pub f2: u64,
}
#[used]
#[no_mangle]
pub static RELRO_64438f8: Relro_64438f8 = Relro_64438f8 {
    f0: EXT_4421f2,
    f1: 0x2d,
    f2: 0xd00000044,
};

#[repr(C)]
pub struct Relro_6450488 {
    pub f0: RelFn,
    pub f1: u64,
    pub f2: u64,
    pub f3: RelFn,
    pub f4: RelFn,
    pub f5: RelFn,
}
#[used]
#[no_mangle]
pub static RELRO_6450488: Relro_6450488 = Relro_6450488 {
    f0: EXT_2df6920,
    f1: 0x28,
    f2: 0x8,
    f3: EXT_2cfe810,
    f4: EXT_2cfe4c0,
    f5: EXT_2cfe6a0,
};

#[repr(C)]
pub struct Relro_6450c08 {
    pub f0: RelFn,
    pub f1: u64,
    pub f2: u64,
}
#[used]
#[no_mangle]
pub static RELRO_6450c08: Relro_6450c08 = Relro_6450c08 {
    f0: EXT_43583d,
    f1: 0x4d,
    f2: 0x120000027a,
};

#[repr(C)]
pub struct Relro_6451a40 {
    pub f0: RelFn,
    pub f1: u64,
    pub f2: u64,
    pub f3: RelFn,
}
#[used]
#[no_mangle]
pub static RELRO_6451a40: Relro_6451a40 = Relro_6451a40 {
    f0: EXT_2dfdaf0,
    f1: 0x20,
    f2: 0x8,
    f3: EXT_2e370c0,
};

#[repr(C)]
pub struct Relro_64534b0 {
    pub f0: RelFn,
    pub f1: u64,
    pub f2: u64,
    pub f3: RelFn,
}
#[used]
#[no_mangle]
pub static RELRO_64534b0: Relro_64534b0 = Relro_64534b0 {
    f0: EXT_2dee600,
    f1: 0x130,
    f2: 0x8,
    f3: EXT_2e4dac0,
};

