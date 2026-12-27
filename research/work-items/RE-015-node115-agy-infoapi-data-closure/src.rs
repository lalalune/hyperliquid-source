#![forbid(unsafe_code)]
#![allow(dead_code, non_upper_case_globals)]

use std::sync::LazyLock;

#[repr(C)]
pub struct PairF64 { pub a: u32, pub b: u32, pub c: f64 }

#[repr(C)]
pub struct PanicLocation { pub file: &'static str, pub line: u32, pub col: u32 }

#[repr(C)]
pub struct TraitVtable<const N: usize> {
    pub drop_in_place: Option<fn()>,
    pub size: usize,
    pub align: usize,
    pub methods: [fn(); N],
}

fn stub_fn() {}
fn init_624() -> [u8; 624] { [0u8; 624] }
fn init_20() -> [u8; 20] { [0u8; 20] }
static DUMMY_U8: u8 = 0;

const fn pow10_table() -> [f64; 256] {
    let mut out = [1.0f64; 256];
    let mut i = 1usize;
    while i < 256 {
        out[i] = out[i - 1] * 10.0;
        i += 1;
    }
    out
}

const fn make_jt<const N: usize>(fn_va: i64, jt_va: i64, block_offsets: [i64; N]) -> [i32; N] {
    let mut out = [0i32; N];
    let mut i = 0usize;
    while i < N {
        out[i] = (fn_va + block_offsets[i] - jt_va) as i32;
        i += 1;
    }
    out
}

pub fn fmt_post_only_until(a: u64, b: u64) -> String {
    format!("time={a} before post_only_until_time={b}")
}

pub static RO_STR_4318ae: [u8; 36] = [105, 110, 102, 111, 95, 115, 101, 114, 118, 101, 114, 47, 115, 114, 99, 47, 115, 97, 118, 101, 95, 108, 52, 95, 115, 110, 97, 112, 115, 104, 111, 116, 115, 46, 114, 115];
pub static RO_STR_431ab1: [u8; 25] = [105, 110, 102, 111, 95, 115, 101, 114, 118, 101, 114, 47, 115, 114, 99, 47, 114, 111, 117, 116, 101, 114, 46, 114, 115];
pub static RO_STR_431acb: [u8; 26] = [105, 110, 102, 111, 95, 115, 101, 114, 118, 101, 114, 47, 115, 114, 99, 47, 104, 97, 110, 100, 108, 101, 114, 46, 114, 115];
pub static RO_STR_432b83: [u8; 42] = [105, 110, 102, 111, 95, 115, 101, 114, 118, 101, 114, 47, 115, 114, 99, 47, 97, 98, 99, 105, 95, 115, 116, 97, 116, 101, 95, 105, 110, 102, 111, 95, 104, 97, 110, 100, 108, 101, 114, 46, 114, 115];
pub static RO_STR_43ae5b: [u8; 26] = [105, 110, 102, 111, 95, 115, 101, 114, 118, 101, 114, 47, 115, 114, 99, 47, 117, 115, 101, 114, 95, 105, 112, 46, 114, 115];
pub static RO_STR_449e6a: [u8; 33] = [105, 110, 102, 111, 95, 115, 101, 114, 118, 101, 114, 47, 115, 114, 99, 47, 104, 97, 110, 100, 108, 101, 95, 114, 101, 113, 117, 101, 115, 116, 46, 114, 115];
pub static RO_STR_44acf9: [u8; 35] = [105, 110, 102, 111, 95, 115, 101, 114, 118, 101, 114, 47, 115, 114, 99, 47, 102, 95, 116, 121, 112, 101, 115, 47, 112, 111, 115, 105, 116, 105, 111, 110, 46, 114, 115];
pub static RO_STR_44bdbc: [u8; 61] = [47, 104, 111, 109, 101, 47, 117, 98, 117, 110, 116, 117, 47, 104, 108, 47, 99, 111, 100, 101, 95, 77, 97, 105, 110, 110, 101, 116, 47, 122, 95, 118, 101, 110, 100, 111, 114, 47, 97, 120, 117, 109, 47, 115, 114, 99, 47, 104, 97, 110, 100, 108, 101, 114, 47, 109, 111, 100, 46, 114, 115];
pub static RO_STR_4516e0: [u8; 16] = [98, 111, 114, 114, 111, 119, 89, 101, 97, 114, 108, 121, 82, 97, 116, 101];
pub static RO_F64X2_451ce0: [f64; 2] = [0.0, 1_000_000.0];
pub static RO_STR_452b20: [u8; 16] = [115, 117, 112, 112, 108, 121, 89, 101, 97, 114, 108, 121, 82, 97, 116, 101];
pub static RO_STR_458d98: [u8; 8] = [102, 101, 101, 83, 99, 97, 108, 101];
pub static RO_STR_458e00: [u8; 8] = [105, 115, 111, 108, 97, 116, 101, 100];
pub static RO_F64_459128: f64 = 1_000_000_000_000_000.0;
pub static RO_STR_459890: [u8; 8] = [111, 117, 116, 99, 111, 109, 101, 115];
pub static RO_PAIR_459898: PairF64 = PairF64 { a: 8389, b: 2672, c: 0.32 };
pub static RO_POW10_5f1880: [f64; 256] = pow10_table();
pub static RO_JT_5f45d0: [i32; 55] = make_jt(41140016, 6243792, [63, 5312, 4523, 4901, 3337, 6221, 6716, 5090, 7280, 3959, 7127, 2871, 3737, 6563, 2285, 4712, 1943, 5690, 6905, 8411, 6032, 6374, 8033, 8789, 4370, 4181, 9542, 1532, 8942, 9164, 7502, 5501, 7691, 2474, 1721, 1226, 1379, 695, 9353, 8222, 3548, 5879, 8600, 506, 2132, 7880, 10073, 1073, 2627, 3093, 317, 10279, 9920, 884, 9731]);
pub static RO_STR_5f6170: [u8; 7] = [114, 101, 113, 117, 101, 115, 116];
pub static RO_STR_5f6177: [u8; 7] = [111, 117, 116, 80, 97, 116, 104];
pub static RO_STR_5f6193: [u8; 3] = [100, 101, 120];
pub static RO_STR_5f61c9: [u8; 5] = [118, 101, 110, 117, 101];
pub static RO_STR_5f6264: [u8; 6] = [108, 101, 97, 100, 101, 114];
pub static RO_STR_5f6315: [u8; 7] = [98, 117, 105, 108, 100, 101, 114];
pub static RO_STR_5f63b5: [u8; 5] = [116, 111, 107, 101, 110];
pub static RO_STR_5f6449: [u8; 7] = [111, 117, 116, 99, 111, 109, 101];
pub static RO_STR_5f6450: [u8; 11] = [111, 110, 108, 121, 95, 117, 115, 101, 95, 100, 98];
pub static RO_JT_5fff28: [i32; 4] = make_jt(43422112, 6291240, [38, 277, 264, 139]);
pub static RO_JT_6003cc: [i32; 4] = make_jt(43523200, 6292428, [37, 282, 269, 143]);
pub static RO_JT_60046c: [i32; 4] = make_jt(43528480, 6292588, [37, 282, 269, 143]);
pub static RO_STR_601786: [u8; 20] = [117, 115, 101, 114, 95, 114, 111, 108, 101, 95, 99, 97, 99, 104, 101, 95, 112, 101, 101, 107];
pub static RO_STR_60179a: [u8; 22] = [117, 115, 101, 114, 95, 114, 111, 108, 101, 95, 99, 97, 99, 104, 101, 95, 117, 112, 100, 97, 116, 101];
pub static RO_JT_640ac0: [i32; 55] = make_jt(49084880, 6556352, [399, 422, 60, 532, 60, 552, 443, 339, 60, 466, 289, 216, 170, 207, 113, 60, 60, 60, 558, 60, 60, 60, 60, 506, 330, 60, 60, 60, 60, 60, 60, 376, 512, 104, 253, 500, 604, 60, 147, 60, 60, 298, 60, 307, 95, 610, 60, 598, 60, 60, 60, 138, 592, 60, 60]);
pub static RO_STR_641c81: [u8; 9] = [114, 101, 113, 117, 101, 115, 116, 101, 100];
pub static RO_STR_641c8a: [u8; 11] = [115, 116, 97, 107, 105, 110, 103, 85, 115, 101, 114];
pub static RO_STR_641c95: [u8; 11] = [116, 114, 97, 100, 105, 110, 103, 85, 115, 101, 114];
pub static RO_STR_641e34: [u8; 12] = [99, 111, 110, 116, 101, 110, 116, 45, 116, 121, 112, 101];
pub static RO_STR_642683: [u8; 5] = [102, 97, 108, 115, 101];
pub static RO_STR_642688: [u8; 1] = [93];
pub static RO_JT_642fe0: [i32; 156] = make_jt(49305008, 6565856, [792, 406, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 406, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 406, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 272, 424, 424, 424, 424, 424, 424, 424, 406, 406, 424, 272, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 406, 424, 424, 937, 878, 1023, 424, 424, 424, 424, 406, 792, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 999, 999]);
pub static RO_JT_643250: [i32; 26] = make_jt(49305008, 6566480, [406, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 342, 424, 406, 424, 406]);
pub static RO_JT_6432b8: [i32; 36] = make_jt(49305008, 6566584, [424, 424, 424, 1088, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 424, 1161, 424, 424, 424, 424, 424, 854, 424, 424, 424, 424, 424, 854, 424, 854, 854, 1283, 424, 424, 1193, 424]);
pub static RO_JT_643348: [i32; 7] = make_jt(49305008, 6566728, [967, 967, 424, 424, 424, 999, 999]);
pub static RO_STR_643374: [u8; 11] = [100, 101, 115, 99, 114, 105, 112, 116, 105, 111, 110];
pub static RO_STR_64337f: [u8; 11] = [100, 105, 115, 112, 108, 97, 121, 78, 97, 109, 101];
pub static RO_STR_643467: [u8; 5] = [99, 114, 111, 115, 115];
pub static RO_STR_64346c: [u8; 5] = [118, 97, 108, 117, 101];
pub static RO_STR_643471: [u8; 6] = [114, 97, 119, 85, 115, 100];
pub static RO_STR_643e18: [u8; 7] = [98, 97, 108, 97, 110, 99, 101];
pub static RO_STR_643e1f: [u8; 11] = [117, 116, 105, 108, 105, 122, 97, 116, 105, 111, 110];
pub static RO_STR_643e2a: [u8; 13] = [116, 111, 116, 97, 108, 83, 117, 112, 112, 108, 105, 101, 100];
pub static RO_STR_643e37: [u8; 13] = [116, 111, 116, 97, 108, 66, 111, 114, 114, 111, 119, 101, 100];
pub static RO_STR_644193: [u8; 10] = [111, 112, 101, 110, 79, 114, 100, 101, 114, 115];
pub static RO_STR_6443be: [u8; 15] = [116, 111, 116, 97, 108, 78, 101, 116, 68, 101, 112, 111, 115, 105, 116];
pub static RO_STR_644408: [u8; 27] = [104, 97, 110, 100, 108, 101, 95, 114, 101, 113, 117, 101, 115, 116, 95, 114, 97, 116, 101, 95, 108, 105, 109, 105, 116, 101, 114];
pub static RO_MARGIN_644428: [(u64, u64); 3] = [(25, 30_000_000_000_000), (20, 5_000_000_000_000), (10, 2_000_000_000_000)];
pub static RO_STR_644458: [u8; 5] = [118, 101, 110, 117, 101];
pub static RO_STR_64445d: [u8; 11] = [100, 101, 97, 99, 116, 105, 118, 97, 116, 101, 100];
pub static RO_STR_644468: [u8; 12] = [115, 117, 98, 68, 101, 112, 108, 111, 121, 101, 114, 115];
pub static RO_STR_644474: [u8; 6] = [97, 99, 116, 105, 118, 101];
pub static RO_STR_64447a: [u8; 7] = [115, 101, 116, 116, 108, 101, 100];
pub static RO_STR_6444d1: [u8; 9] = [113, 117, 101, 115, 116, 105, 111, 110, 115];
pub static RO_STR_6444da: [u8; 9] = [100, 101, 112, 108, 111, 121, 101, 114, 115];
pub static RO_STR_6444e3: [u8; 7] = [111, 117, 116, 99, 111, 109, 101];
pub static RO_STR_6444ea: [u8; 9] = [115, 105, 100, 101, 83, 112, 101, 99, 115];
pub static RO_STR_6444f3: [u8; 10] = [113, 117, 111, 116, 101, 84, 111, 107, 101, 110];
pub static RO_STR_64452c: [u8; 10] = [100, 101, 120, 84, 111, 83, 116, 97, 116, 101];
pub static RO_STR_6445e1: [u8; 12] = [109, 97, 114, 103, 105, 110, 84, 97, 98, 108, 101, 115];
pub static RO_STR_6445ed: [u8; 15] = [99, 111, 108, 108, 97, 116, 101, 114, 97, 108, 84, 111, 107, 101, 110];
pub static RO_STR_7c8acc: [u8; 13] = [105, 110, 118, 97, 108, 105, 100, 32, 118, 101, 110, 117, 101];
pub static RO_ADDR20_7c93a9: [u8; 20] = [0x4f, 0xae, 0xc9, 0x3f, 0xf9, 0x8a, 0xb5, 0x8b, 0xac, 0xb9, 0x3d, 0xda, 0x55, 0x0b, 0xcb, 0x82, 0x94, 0xe5, 0x90, 0xee];
pub static RO_STR_9245d8: [u8; 5] = [99, 114, 111, 115, 115];
pub static RO_STR_9245dd: [u8; 5] = [118, 97, 108, 117, 101];
pub static RO_STR_9245e2: [u8; 6] = [114, 97, 119, 85, 115, 100];
pub static RR_BVT_6403fc0: [fn(); 5] = [stub_fn as fn(); 5];
pub static RR_BVT_6404008: [fn(); 5] = [stub_fn as fn(); 5];
pub static RR_BVT_64040c0: [fn(); 5] = [stub_fn as fn(); 5];
pub static RR_BVT_64040e8: [fn(); 5] = [stub_fn as fn(); 5];
pub static RR_LOC_642cd18: PanicLocation = PanicLocation { file: "info_server/src/save_l4_snapshots.rs", line: 51, col: 45 };
pub static RR_LOC_642cd30: PanicLocation = PanicLocation { file: "info_server/src/save_l4_snapshots.rs", line: 51, col: 80 };
pub static RR_VT_64411d8: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 40, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6441a28: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 72, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6441a48: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 72, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6441a68: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 72, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6441a88: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 72, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_LOC_6441aa8: PanicLocation = PanicLocation { file: "info_server/src/abci_state_info_handler.rs", line: 53, col: 22 };
pub static RR_LOC_6441ac0: PanicLocation = PanicLocation { file: "info_server/src/abci_state_info_handler.rs", line: 686, col: 1 };
pub static RR_LOC_6441ad8: PanicLocation = PanicLocation { file: "info_server/src/abci_state_info_handler.rs", line: 664, col: 120 };
pub static RR_LOC_6441af0: PanicLocation = PanicLocation { file: "info_server/src/abci_state_info_handler.rs", line: 600, col: 86 };
pub static RR_LOC_6441b08: PanicLocation = PanicLocation { file: "info_server/src/abci_state_info_handler.rs", line: 602, col: 46 };
pub static RR_LOC_6441b20: PanicLocation = PanicLocation { file: "info_server/src/abci_state_info_handler.rs", line: 604, col: 47 };
pub static RR_LOC_6441b38: PanicLocation = PanicLocation { file: "info_server/src/abci_state_info_handler.rs", line: 611, col: 43 };
pub static RR_LOC_6441b50: PanicLocation = PanicLocation { file: "info_server/src/abci_state_info_handler.rs", line: 714, col: 38 };
pub static RR_LOC_6441b68: PanicLocation = PanicLocation { file: "info_server/src/abci_state_info_handler.rs", line: 633, col: 14 };
pub static RR_LOC_6441b80: PanicLocation = PanicLocation { file: "info_server/src/abci_state_info_handler.rs", line: 628, col: 83 };
pub static RR_LOC_6441b98: PanicLocation = PanicLocation { file: "info_server/src/abci_state_info_handler.rs", line: 648, col: 31 };
pub static RR_VT_6441e80: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 496, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_LOC_6441ea0: PanicLocation = PanicLocation { file: "info_server/src/abci_state_info_handler.rs", line: 156, col: 21 };
pub static RR_LOC_6441eb8: PanicLocation = PanicLocation { file: "info_server/src/abci_state_info_handler.rs", line: 198, col: 72 };
pub static RR_LOC_6441ed0: PanicLocation = PanicLocation { file: "info_server/src/abci_state_info_handler.rs", line: 148, col: 92 };
pub static RR_VT_6442720: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 32, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6442740: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 48, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6442760: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 48, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6442780: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 56, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_64427a0: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 32, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_64427c0: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 48, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_64427e0: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 48, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6442800: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 32, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6442820: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 64, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6442840: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 48, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6442860: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 32, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6442880: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 48, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_64428a0: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 48, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_64428c0: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 48, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_64428e0: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 80, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6442900: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 80, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6442920: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 32, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6442940: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 32, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6442960: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 48, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6442980: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 48, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_64429a0: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 32, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_64429c0: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 48, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_64429e0: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 80, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6442a00: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 48, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6442a20: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 32, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6442a40: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 48, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6442a60: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 40, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6442a80: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 48, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6442aa0: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 48, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6442ac0: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 32, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6442ae0: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 40, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6442b00: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 80, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6442b20: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 56, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6442b40: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 48, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6442b60: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 72, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6442b80: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 56, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6442ba0: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 32, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6442bc0: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 32, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6442be0: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 48, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6442c00: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 48, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6442c20: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 32, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6442c40: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 32, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6442c60: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 40, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6442c80: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 56, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6442ca0: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 48, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6442cc0: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 48, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6442ce0: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 56, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6442d00: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 32, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6442d20: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 48, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6442d40: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 48, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6442d60: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 80, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6442d80: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 32, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6442da0: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 48, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6442dc0: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 56, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_LOC_6442de0: PanicLocation = PanicLocation { file: "info_server/src/abci_state_info_handler.rs", line: 82, col: 16 };
pub static RR_LOC_6442df8: PanicLocation = PanicLocation { file: "info_server/src/abci_state_info_handler.rs", line: 81, col: 12 };
pub static RR_VT_6442e10: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 48, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6442e30: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 72, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6442e50: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 72, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6442e70: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 56, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6442e90: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 64, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6442eb0: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 48, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6442ed0: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 48, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6442ef0: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 64, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6442f10: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 48, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6442f30: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 64, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6442f50: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 88, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6442f70: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 64, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6442f90: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 64, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6442fb0: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 64, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6442fd0: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 64, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6442ff0: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 48, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6443010: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 48, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6443050: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 64, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6443070: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 48, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6443090: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 64, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_64430b0: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 96, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_64430d0: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 48, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_64430f0: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 48, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6443110: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 56, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6443130: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 64, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6443150: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 64, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6443170: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 48, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6443190: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 48, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_64431b0: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 64, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_64431d0: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 64, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_64431f0: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 48, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6443210: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 72, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6443230: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 48, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6443250: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 64, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6443270: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 72, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6443290: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 48, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_64432b0: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 64, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_64432d0: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 56, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_64432f0: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 72, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6443310: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 96, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6443330: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 64, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6443350: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 96, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6443370: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 64, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6443390: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 64, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_64433b0: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 64, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_64433d0: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 64, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_64433f0: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 64, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6443410: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 80, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6443430: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 64, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6443450: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 72, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6443470: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 64, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_6443490: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 96, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_VT_64434b0: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 96, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_LOC_64434d0: PanicLocation = PanicLocation { file: "info_server/src/abci_state_info_handler.rs", line: 127, col: 12 };
pub static RR_LOC_6446310: PanicLocation = PanicLocation { file: "info_server/src/abci_state_info_handler.rs", line: 693, col: 1 };
pub static RR_LOC_6446388: PanicLocation = PanicLocation { file: "info_server/src/abci_state_info_handler.rs", line: 835, col: 13 };
pub static RR_LOC_64463a0: PanicLocation = PanicLocation { file: "info_server/src/abci_state_info_handler.rs", line: 838, col: 41 };
pub static RR_LOC_644ca78: PanicLocation = PanicLocation { file: "info_server/src/f_types/position.rs", line: 63, col: 68 };
pub static RR_LOC_64503c0: PanicLocation = PanicLocation { file: "info_server/src/handle_request.rs", line: 49, col: 19 };
pub static RR_LOC_64503d8: PanicLocation = PanicLocation { file: "info_server/src/handle_request.rs", line: 30, col: 19 };
pub static RR_LOC_64503f0: PanicLocation = PanicLocation { file: "info_server/src/handle_request.rs", line: 120, col: 79 };
pub static RR_LOC_6450408: PanicLocation = PanicLocation { file: "info_server/src/router.rs", line: 45, col: 40 };
pub static RR_LOC_6450420: PanicLocation = PanicLocation { file: "info_server/src/handler.rs", line: 41, col: 105 };
pub static RR_LOC_6450438: PanicLocation = PanicLocation { file: "info_server/src/user_ip.rs", line: 28, col: 48 };
pub static RR_VT_6450450: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 304, align: 8, methods: [stub_fn as fn(); 1] };
pub static RR_PT55_6460d58: [&'static u8; 55] = [&DUMMY_U8; 55];
pub static RR_BVT_64615e0: [fn(); 5] = [stub_fn as fn(); 5];
pub static RR_VT_6484078: TraitVtable<2> = TraitVtable { drop_in_place: None, size: 8, align: 8, methods: [stub_fn as fn(); 2] };
pub static RR_VT_6484140: TraitVtable<1> = TraitVtable { drop_in_place: Some(stub_fn as fn()), size: 112, align: 16, methods: [stub_fn as fn(); 1] };
pub static RR_LOC_64a2af8: PanicLocation = PanicLocation { file: "info_server/src/f_types/position.rs", line: 63, col: 68 };
pub static DATA_LAZY_64f3a18: LazyLock<[u8; 624], fn() -> [u8; 624]> = LazyLock::new(init_624);
pub static DATA_LAZY_64fda20: LazyLock<[u8; 20], fn() -> [u8; 20]> = LazyLock::new(init_20);
