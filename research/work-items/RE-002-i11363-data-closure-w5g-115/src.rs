#![forbid(unsafe_code)]
#![allow(dead_code)]

use core::cell::Cell;
use core::sync::atomic::{AtomicU8, AtomicUsize};
use std::sync::LazyLock;

// ============================================================================
// 1. Typed numeric, SIMD, and length-table .rodata constants
// ============================================================================

pub static SIMD_OBSERVER_MASK: [u8; 16] = *b"observer\0\0\0\0\0\0\0\0";
pub static SIMD_COLON_16: [u8; 16] = [b':'; 16];
pub static F64_PAIR_4_8: [f64; 2] = [4.0, 8.0];
pub static SIMD_SLASH_8_ZERO_8: [u8; 16] = *b"////////\0\0\0\0\0\0\0\0";
pub static F64_PAIR_1_2: [f64; 2] = [1.0, 2.0];
pub static SIMD_COLON_8_ZERO_8: [u8; 16] = *b"::::::::\0\0\0\0\0\0\0\0";
pub static U64_LEN_LEVEL_4: [usize; 4] = [5, 4, 4, 5];
pub static F64_1E_NEG_9: f64 = 1e-9;
const _: () = assert!(F64_1E_NEG_9.to_bits() == 0x3e11_2e0b_e826_d695);
pub static F64_BACKOFF_3: [f64; 3] = [1.0, 5.0, 30.0];
pub static U64_LEN_CRATE_DEBUG_13: [usize; 13] = [4, 8, 5, 4, 5, 5, 2, 2, 4, 10, 8, 2, 6];
pub static U64_LEN_CRATE_LOWER_13: [usize; 13] = [4, 9, 5, 4, 5, 5, 2, 2, 4, 10, 9, 2, 7];
pub static U8_ONE: u8 = 1;

// ============================================================================
// 2. Direct & pointer-reached .rodata string literals
// ============================================================================

pub static RODATA_STRINGS: &[&str] = &[
    " ",
    "%Y-%m-%dT%H:%M:%S%.3fZ",
    "--restart-style LoopParent",
    "--rm",
    "--running-from-script",
    "://localhost:3001/",
    "AbsoluteUriRequired",
    "Db",
    "Debug",
    "Diff",
    "DispatchGone",
    "Error",
    "EvmRpc",
    "ExpectedPhraseNotFound",
    "Info",
    "Infra",
    "L1",
    "LINER_FLUSH_PERIOD",
    "LoopParent",
    "ManualUpgrade",
    "N/A (non-production)",
    "NetUtils",
    "Nexus",
    "Nn",
    "NoUpgrade",
    "Node",
    "OutcomeSubDeployerActionVariant",
    "PeriBase",
    "Peripheral",
    "Registering request",
    "Release",
    "Snapshot",
    "StakingLink",
    "Study",
    "Test",
    "Trade",
    "UnexpectedPhraseFound",
    "Unfold must not be polled after it returned `Poll::Ready(None)`",
    "UnsupportedRequestMethod",
    "UnsupportedStatusCode",
    "UnsupportedVersion",
    "Warn",
    "WebSandbox",
    "WebSandboxPublic",
    "WithoutShutdownNonHttp1",
    "]",
    "api.ipify.org",
    "assertion failed: !is_live",
    "assertion failed: cmd.child.is_none()",
    "assertion failed: cmd.contains(\"--restart-style LoopParent\")",
    "async_wait_inner",
    "base/src/lu.rs",
    "base::lu",
    "begin_block",
    "code_location",
    "consensus out_recver",
    "copy_file",
    "crit msg initialization not applied",
    "crit_msg_n_occurrences",
    "crit_msg_state",
    "daily_liner",
    "db",
    "debug",
    "discriminant",
    "error",
    "evm_rpc",
    "falling back to last known public ip",
    "hb",
    "hbm",
    "hostname -I | awk '{print $1}'",
    "icanhazip.com",
    "ifconfig.me",
    "infra",
    "invalid Address",
    "invalid key",
    "l1",
    "leading characters of Address string must be '0'",
    "live",
    "log_state",
    "monitor disk and api_secrets",
    "net_utils",
    "nexus",
    "nn",
    "occupied entry index",
    "override fraction updater",
    "peri_base",
    "peripheral",
    "release",
    "ren restart file error",
    "run-client",
    "s://api.hyperliquid-testnet.xyz/",
    "s://api.hyperliquid.xyz/",
    "slack alert",
    "string too short to be Address",
    "struct BugAlertAck with 2 elements",
    "struct SignedIndexedUpload with 3 elements",
    "thread_spawn_forever",
    "tokio_scheduled_",
    "tokio_spawn_forever",
    "tokio_spawn_forever ended in an Ok variant",
    "tokio_spawn_forever_scheduled",
    "trade",
    "validator-publisher",
    "vs",
    "warn",
    "{d(%Y-%m-%d %H:%M:%S.%f)} {l} {f}:{L} >>> {m}{n}",
];

// ============================================================================
// 3. LLVM relative switch jump table class probes
// ============================================================================

#[inline(never)]
fn arm_op(acc: &mut u64, k: u64) {
    *acc = acc.wrapping_mul(6364136223846793005).wrapping_add(k);
}

#[inline(never)]
pub fn jt_cls_00(tag: usize, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 => { f(acc, 1000); f(acc, 1002); arm_op(acc, 1002); }
        1 => { f(acc, 1007); arm_op(acc, 1009); f(acc, 1008); }
        2 => { arm_op(acc, 1014); f(acc, 1016); arm_op(acc, 1017); }
        3 => { f(acc, 1021); f(acc, 1023); arm_op(acc, 1023); }
        _ => {}
    }
}

#[inline(never)]
pub fn jt_cls_01(tag: usize, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 => { f(acc, 2000); f(acc, 2002); arm_op(acc, 2002); }
        1 => { f(acc, 2007); arm_op(acc, 2009); f(acc, 2008); }
        2 => { arm_op(acc, 2014); f(acc, 2016); arm_op(acc, 2017); }
        3 => { f(acc, 2021); f(acc, 2023); arm_op(acc, 2023); }
        4 => { f(acc, 2028); arm_op(acc, 2030); f(acc, 2029); }
        _ => {}
    }
}

#[inline(never)]
pub fn jt_cls_02(tag: usize, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 => { f(acc, 3000); f(acc, 3002); arm_op(acc, 3002); }
        1 => { f(acc, 3007); arm_op(acc, 3009); f(acc, 3008); }
        2 => { arm_op(acc, 3014); f(acc, 3016); arm_op(acc, 3017); }
        3 => { f(acc, 3021); f(acc, 3023); arm_op(acc, 3023); }
        4 => { f(acc, 3028); arm_op(acc, 3030); f(acc, 3029); }
        5 => { arm_op(acc, 3035); f(acc, 3037); arm_op(acc, 3038); }
        _ => {}
    }
}

#[inline(never)]
pub fn jt_cls_03(tag: usize, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 => { f(acc, 4000); f(acc, 4002); arm_op(acc, 4002); }
        1 => { f(acc, 4007); arm_op(acc, 4009); f(acc, 4008); }
        2 => { arm_op(acc, 4014); f(acc, 4016); arm_op(acc, 4017); }
        3 | 4 => { f(acc, 4021); f(acc, 4023); arm_op(acc, 4023); }
        5 => { f(acc, 4028); arm_op(acc, 4030); f(acc, 4029); }
        6 => { arm_op(acc, 4035); f(acc, 4037); arm_op(acc, 4038); }
        _ => {}
    }
}

#[inline(never)]
pub fn jt_cls_04(tag: usize, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 => { f(acc, 5000); f(acc, 5002); arm_op(acc, 5002); }
        1 => { f(acc, 5007); arm_op(acc, 5009); f(acc, 5008); }
        2 => { arm_op(acc, 5014); f(acc, 5016); arm_op(acc, 5017); }
        3 => { f(acc, 5021); f(acc, 5023); arm_op(acc, 5023); }
        4 | 6 => { f(acc, 5028); arm_op(acc, 5030); f(acc, 5029); }
        5 => { arm_op(acc, 5035); f(acc, 5037); arm_op(acc, 5038); }
        7 => { f(acc, 5042); f(acc, 5044); arm_op(acc, 5044); }
        8 => { f(acc, 5049); arm_op(acc, 5051); f(acc, 5050); }
        9 => { arm_op(acc, 5056); f(acc, 5058); arm_op(acc, 5059); }
        10 => { f(acc, 5063); f(acc, 5065); arm_op(acc, 5065); }
        11 => { f(acc, 5070); arm_op(acc, 5072); f(acc, 5071); }
        12 => { arm_op(acc, 5077); f(acc, 5079); arm_op(acc, 5080); }
        _ => {}
    }
}

#[inline(never)]
pub fn jt_cls_05(tag: usize, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 => { f(acc, 6000); f(acc, 6002); arm_op(acc, 6002); }
        1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 12 | 13 | 14 | 15 | 16 | 17 | 18 | 20 | 21 | 22 | 23 | 24 | 26 | 27 | 28 | 29 | 30 | 31 => { f(acc, 6007); arm_op(acc, 6009); f(acc, 6008); }
        11 => { arm_op(acc, 6014); f(acc, 6016); arm_op(acc, 6017); }
        19 => { f(acc, 6021); f(acc, 6023); arm_op(acc, 6023); }
        25 => { f(acc, 6028); arm_op(acc, 6030); f(acc, 6029); }
        32 => { arm_op(acc, 6035); f(acc, 6037); arm_op(acc, 6038); }
        _ => {}
    }
}

// ============================================================================
// 4. LLVM relative lookup table probes (.rodata..Lswitch.table.*.rel)
// ============================================================================

#[repr(u8)]
pub enum RelEnum00 { V0 = 0, V1 = 1, V2 = 2, V3 = 3, V4 = 4, V5 = 5, V6 = 6, V7 = 7, V8 = 8, V9 = 9, V10 = 10, V11 = 11, V12 = 12 }
#[inline(never)]
pub fn rel_lookup_00(e: &RelEnum00) -> &'static str {
    match e {
        RelEnum00::V0 => "Base",
        RelEnum00::V1 => "PeriBase",
        RelEnum00::V2 => "Infra",
        RelEnum00::V3 => "Live",
        RelEnum00::V4 => "Nexus",
        RelEnum00::V5 => "Trade",
        RelEnum00::V6 => "Nn",
        RelEnum00::V7 => "L1",
        RelEnum00::V8 => "Node",
        RelEnum00::V9 => "Peripheral",
        RelEnum00::V10 => "NetUtils",
        RelEnum00::V11 => "Db",
        RelEnum00::V12 => "EvmRpc",
    }
}

#[repr(u8)]
pub enum RelEnum01 { V0 = 0, V1 = 1, V2 = 2, V3 = 3 }
#[inline(never)]
pub fn rel_lookup_01(e: &RelEnum01) -> &'static str {
    match e {
        RelEnum01::V0 => "Error",
        RelEnum01::V1 => "Warn",
        RelEnum01::V2 => "Info",
        RelEnum01::V3 => "Debug",
    }
}

#[repr(u8)]
pub enum RelEnum02 { V0 = 0, V1 = 1, V2 = 2 }
#[inline(never)]
pub fn rel_lookup_02(e: &RelEnum02) -> &'static str {
    match e {
        RelEnum02::V0 => "User",
        RelEnum02::V1 => "Library",
        RelEnum02::V2 => "Remote",
    }
}

#[repr(u8)]
pub enum RelEnum03 { V0 = 0, V1 = 1, V2 = 2, V3 = 3, V4 = 4, V5 = 5, V6 = 6, V7 = 7, V8 = 8, V9 = 9, V10 = 10, V11 = 11, V12 = 12, V13 = 13, V14 = 14, V15 = 15, V16 = 16, V17 = 17, V18 = 18, V19 = 19, V20 = 20, V21 = 21, V22 = 22, V23 = 23, V24 = 24, V25 = 25, V26 = 26, V27 = 27, V28 = 28, V29 = 29, V30 = 30, V31 = 31, V32 = 32, V33 = 33, V34 = 34, V35 = 35, V36 = 36, V37 = 37, V38 = 38, V39 = 39, V40 = 40, V41 = 41 }
#[inline(never)]
pub fn rel_lookup_03(e: &RelEnum03) -> &'static str {
    match e {
        RelEnum03::V0 => "NotFound",
        RelEnum03::V1 => "PermissionDenied",
        RelEnum03::V2 => "ConnectionRefused",
        RelEnum03::V3 => "ConnectionReset",
        RelEnum03::V4 => "HostUnreachable",
        RelEnum03::V5 => "NetworkUnreachable",
        RelEnum03::V6 => "ConnectionAborted",
        RelEnum03::V7 => "NotConnected",
        RelEnum03::V8 => "AddrInUse",
        RelEnum03::V9 => "AddrNotAvailable",
        RelEnum03::V10 => "NetworkDown",
        RelEnum03::V11 => "BrokenPipe",
        RelEnum03::V12 => "AlreadyExists",
        RelEnum03::V13 => "WouldBlock",
        RelEnum03::V14 => "NotADirectory",
        RelEnum03::V15 => "IsADirectory",
        RelEnum03::V16 => "DirectoryNotEmpty",
        RelEnum03::V17 => "ReadOnlyFilesystem",
        RelEnum03::V18 => "FilesystemLoop",
        RelEnum03::V19 => "StaleNetworkFileHandle",
        RelEnum03::V20 => "InvalidInput",
        RelEnum03::V21 => "InvalidData",
        RelEnum03::V22 => "TimedOut",
        RelEnum03::V23 => "WriteZero",
        RelEnum03::V24 => "StorageFull",
        RelEnum03::V25 => "NotSeekable",
        RelEnum03::V26 => "QuotaExceeded",
        RelEnum03::V27 => "FileTooLarge",
        RelEnum03::V28 => "ResourceBusy",
        RelEnum03::V29 => "ExecutableFileBusy",
        RelEnum03::V30 => "Deadlock",
        RelEnum03::V31 => "CrossesDevices",
        RelEnum03::V32 => "TooManyLinks",
        RelEnum03::V33 => "InvalidFilename",
        RelEnum03::V34 => "ArgumentListTooLong",
        RelEnum03::V35 => "Interrupted",
        RelEnum03::V36 => "Unsupported",
        RelEnum03::V37 => "UnexpectedEof",
        RelEnum03::V38 => "OutOfMemory",
        RelEnum03::V39 => "InProgress",
        RelEnum03::V40 => "Other",
        RelEnum03::V41 => "Uncategorized",
    }
}

#[repr(u8)]
pub enum RelEnum04 { V0 = 0, V1 = 1, V2 = 2, V3 = 3, V4 = 4, V5 = 5, V6 = 6, V7 = 7, V8 = 8, V9 = 9, V10 = 10, V11 = 11 }
#[inline(never)]
pub fn rel_lookup_04(e: &RelEnum04) -> &'static str {
    match e {
        RelEnum04::V0 => "inactive stream",
        RelEnum04::V1 => "unexpected frame type",
        RelEnum04::V2 => "payload too big",
        RelEnum04::V3 => "rejected",
        RelEnum04::V4 => "release capacity too big",
        RelEnum04::V5 => "stream ID overflowed",
        RelEnum04::V6 => "malformed headers",
        RelEnum04::V7 => "request URI missing scheme and authority",
        RelEnum04::V8 => "poll_reset after send_response is illegal",
        RelEnum04::V9 => "send_ping before received previous pong",
        RelEnum04::V10 => "sending SETTINGS before received previous ACK",
        RelEnum04::V11 => "sending PUSH_PROMISE to peer who disabled server push",
    }
}

#[repr(u8)]
pub enum RelEnum05 { V0 = 0, V1 = 1, V2 = 2 }
#[inline(never)]
pub fn rel_lookup_05(e: &RelEnum05) -> &'static str {
    match e {
        RelEnum05::V0 => "Stop",
        RelEnum05::V1 => "Return",
        RelEnum05::V2 => "SelfDestruct",
    }
}

#[repr(u8)]
pub enum RelEnum06 { V0 = 0, V1 = 1, V2 = 2, V3 = 3, V4 = 4, V5 = 5, V6 = 6, V7 = 7, V8 = 8, V9 = 9, V10 = 10, V11 = 11 }
#[inline(never)]
pub fn rel_lookup_06(e: &RelEnum06) -> &'static str {
    match e {
        RelEnum06::V0 => "InactiveStreamId",
        RelEnum06::V1 => "UnexpectedFrameType",
        RelEnum06::V2 => "PayloadTooBig",
        RelEnum06::V3 => "Rejected",
        RelEnum06::V4 => "ReleaseCapacityTooBig",
        RelEnum06::V5 => "OverflowedStreamId",
        RelEnum06::V6 => "MalformedHeaders",
        RelEnum06::V7 => "MissingUriSchemeAndAuthority",
        RelEnum06::V8 => "PollResetAfterSendResponse",
        RelEnum06::V9 => "SendPingWhilePending",
        RelEnum06::V10 => "SendSettingsWhilePending",
        RelEnum06::V11 => "PeerDisabledServerPush",
    }
}

#[repr(u8)]
pub enum RelEnum07 { V0 = 0, V1 = 1, V2 = 2, V3 = 3, V4 = 4, V5 = 5, V6 = 6, V7 = 7, V8 = 8, V9 = 9, V10 = 10, V11 = 11, V12 = 12 }
#[inline(never)]
pub fn rel_lookup_07(e: &RelEnum07) -> &'static str {
    match e {
        RelEnum07::V0 => "Body",
        RelEnum07::V1 => "BodyWriteAborted",
        RelEnum07::V2 => "MakeService",
        RelEnum07::V3 => "Service",
        RelEnum07::V4 => "UnexpectedHeader",
        RelEnum07::V5 => "UnsupportedVersion",
        RelEnum07::V6 => "UnsupportedRequestMethod",
        RelEnum07::V7 => "UnsupportedStatusCode",
        RelEnum07::V8 => "AbsoluteUriRequired",
        RelEnum07::V9 => "NoUpgrade",
        RelEnum07::V10 => "ManualUpgrade",
        RelEnum07::V11 => "WithoutShutdownNonHttp1",
        RelEnum07::V12 => "DispatchGone",
    }
}

#[repr(u8)]
pub enum RelEnum08 { V0 = 0, V1 = 1, V2 = 2, V3 = 3, V4 = 4, V5 = 5, V6 = 6, V7 = 7, V8 = 8, V9 = 9, V10 = 10 }
#[inline(never)]
pub fn rel_lookup_08(e: &RelEnum08) -> &'static str {
    match e {
        RelEnum08::V0 => "Body",
        RelEnum08::V1 => "MakeService",
        RelEnum08::V2 => "Service",
        RelEnum08::V3 => "UnexpectedHeader",
        RelEnum08::V4 => "UnsupportedVersion",
        RelEnum08::V5 => "UnsupportedRequestMethod",
        RelEnum08::V6 => "UnsupportedStatusCode",
        RelEnum08::V7 => "AbsoluteUriRequired",
        RelEnum08::V8 => "NoUpgrade",
        RelEnum08::V9 => "ManualUpgrade",
        RelEnum08::V10 => "WithoutShutdownNonHttp1",
    }
}

// ============================================================================
// 5. .data.rel.ro registrable objects
// ============================================================================

// 5a. &'static str fat pointers (16 B each)
pub static STR_SLICE_2: &'static str = "l1";
pub static STR_SLICE_4: &'static str = ".lz4";
pub static STR_SLICE_11: &'static str = "begin_block";
pub static STR_SLICE_12: &'static str = "discriminant";
pub static STR_SLICE_19: &'static str = "validator-publisher";
pub static STR_SLICE_34: &'static str = "struct BugAlertAck with 2 elements";
pub static STR_SLICE_42: &'static str = "struct SignedIndexedUpload with 3 elements";

// 5b. Empty hashbrown RawTable (32 B: 0x63ff290 covering 0x63ff290 & 0x63ff2a0)
static EMPTY_CTRL_GROUP: [u8; 16] = [0xff; 16];
#[repr(C)]
pub struct EmptyRawTableShape {
    pub ctrl: &'static [u8; 16],
    pub bucket_mask: usize,
    pub growth_left: usize,
    pub items: usize,
}
pub static EMPTY_RAW_TABLE: EmptyRawTableShape = EmptyRawTableShape {
    ctrl: &EMPTY_CTRL_GROUP,
    bucket_mask: 0,
    growth_left: 0,
    items: 0,
};

// 5b2. tracing::Metadata shape (120 B: 0x6401378 pointer-reached from DefaultCallsite 0x64f03e0)
pub trait CallsiteTrait: Sync {
    fn c0(&self) -> usize;
    fn c1(&self) -> usize;
    fn c2(&self) -> usize;
}
impl CallsiteTrait for DefaultCallsite24 {
    #[inline(never)] fn c0(&self) -> usize { 1 }
    #[inline(never)] fn c1(&self) -> usize { 2 }
    #[inline(never)] fn c2(&self) -> usize { 3 }
}
static TRACING_FIELDS_1: [&'static str; 1] = ["discriminant"];
#[repr(C)]
pub struct TracingMetadata120 {
    pub level: usize,
    pub line_tag: u32,
    pub line: u32,
    pub name: &'static str,
    pub target: &'static str,
    pub fields: &'static [&'static str],
    pub callsite: &'static dyn CallsiteTrait,
    pub module_path: Option<&'static str>,
    pub file: Option<&'static str>,
    pub kind: usize,
}
const _: () = assert!(core::mem::size_of::<TracingMetadata120>() == 120);
pub static TRACING_META_120: TracingMetadata120 = TracingMetadata120 {
    level: 2,
    line_tag: 1,
    line: 247,
    name: "tokio_spawn_forever",
    target: "base::lu",
    fields: &TRACING_FIELDS_1,
    callsite: &CALLSITE_24,
    module_path: Some("base::lu"),
    file: Some("base/src/lu.rs"),
    kind: 2,
};

// 5c. dyn Trait vtables
pub trait OneMethod { fn m0(&self) -> usize; }
pub trait TwoMethods { fn m0(&self) -> usize; fn m1(&self) -> usize; }
pub trait ThreeMethods { fn m0(&self) -> usize; fn m1(&self) -> usize; fn m2(&self) -> usize; }

#[derive(Copy, Clone)] pub struct CopyS0A1;
const _: () = assert!(core::mem::size_of::<CopyS0A1>() == 0 && core::mem::align_of::<CopyS0A1>() == 1);
#[derive(Copy, Clone)] pub struct CopyS16A8(pub [u64; 2]);
const _: () = assert!(core::mem::size_of::<CopyS16A8>() == 16 && core::mem::align_of::<CopyS16A8>() == 8);
#[derive(Copy, Clone)] pub struct CopyS8A8(pub [u64; 1]);
const _: () = assert!(core::mem::size_of::<CopyS8A8>() == 8 && core::mem::align_of::<CopyS8A8>() == 8);
pub struct DropS160A8 { pub pad: [u64; 17], pub buf: Vec<u8> }
const _: () = assert!(core::mem::size_of::<DropS160A8>() == 160 && core::mem::align_of::<DropS160A8>() == 8);
pub struct DropS224A8 { pub pad: [u64; 25], pub buf: Vec<u8> }
const _: () = assert!(core::mem::size_of::<DropS224A8>() == 224 && core::mem::align_of::<DropS224A8>() == 8);
pub struct DropS2464A8 { pub pad: [u64; 305], pub buf: Vec<u8> }
const _: () = assert!(core::mem::size_of::<DropS2464A8>() == 2464 && core::mem::align_of::<DropS2464A8>() == 8);
pub struct DropS24A8(pub Vec<u8>);
const _: () = assert!(core::mem::size_of::<DropS24A8>() == 24 && core::mem::align_of::<DropS24A8>() == 8);
pub struct DropS32A8 { pub pad: [u64; 1], pub buf: Vec<u8> }
const _: () = assert!(core::mem::size_of::<DropS32A8>() == 32 && core::mem::align_of::<DropS32A8>() == 8);
pub struct DropS336A8 { pub pad: [u64; 39], pub buf: Vec<u8> }
const _: () = assert!(core::mem::size_of::<DropS336A8>() == 336 && core::mem::align_of::<DropS336A8>() == 8);
pub struct DropS40A8 { pub pad: [u64; 2], pub buf: Vec<u8> }
const _: () = assert!(core::mem::size_of::<DropS40A8>() == 40 && core::mem::align_of::<DropS40A8>() == 8);
pub struct DropS552A8 { pub pad: [u64; 66], pub buf: Vec<u8> }
const _: () = assert!(core::mem::size_of::<DropS552A8>() == 552 && core::mem::align_of::<DropS552A8>() == 8);
pub struct DropS6864A8 { pub pad: [u64; 855], pub buf: Vec<u8> }
const _: () = assert!(core::mem::size_of::<DropS6864A8>() == 6864 && core::mem::align_of::<DropS6864A8>() == 8);
pub struct DropS8A8(pub Box<u8>);
const _: () = assert!(core::mem::size_of::<DropS8A8>() == 8 && core::mem::align_of::<DropS8A8>() == 8);
pub struct DropS48A8 { pub pad: [u64; 3], pub buf: Vec<u8> }
const _: () = assert!(core::mem::size_of::<DropS48A8>() == 48 && core::mem::align_of::<DropS48A8>() == 8);
#[derive(Copy, Clone)] pub struct CopyS24A8(pub [u64; 3]);
const _: () = assert!(core::mem::size_of::<CopyS24A8>() == 24 && core::mem::align_of::<CopyS24A8>() == 8);
pub struct DropS112A8 { pub pad: [u64; 11], pub buf: Vec<u8> }
const _: () = assert!(core::mem::size_of::<DropS112A8>() == 112 && core::mem::align_of::<DropS112A8>() == 8);

impl OneMethod for CopyS0A1 { #[inline(never)] fn m0(&self) -> usize { 1 } }
#[inline(never)] pub fn unsize_vt1_d0_s0_a1(x: &CopyS0A1) -> &dyn OneMethod { x }
impl OneMethod for CopyS16A8 { #[inline(never)] fn m0(&self) -> usize { 17 } }
#[inline(never)] pub fn unsize_vt1_d0_s16_a8(x: &CopyS16A8) -> &dyn OneMethod { x }
impl OneMethod for CopyS8A8 { #[inline(never)] fn m0(&self) -> usize { 9 } }
#[inline(never)] pub fn unsize_vt1_d0_s8_a8(x: &CopyS8A8) -> &dyn OneMethod { x }
impl OneMethod for DropS160A8 { #[inline(never)] fn m0(&self) -> usize { 161 } }
#[inline(never)] pub fn unsize_vt1_d1_s160_a8(x: &DropS160A8) -> &dyn OneMethod { x }
impl OneMethod for DropS224A8 { #[inline(never)] fn m0(&self) -> usize { 225 } }
#[inline(never)] pub fn unsize_vt1_d1_s224_a8(x: &DropS224A8) -> &dyn OneMethod { x }
impl OneMethod for DropS2464A8 { #[inline(never)] fn m0(&self) -> usize { 2465 } }
#[inline(never)] pub fn unsize_vt1_d1_s2464_a8(x: &DropS2464A8) -> &dyn OneMethod { x }
impl OneMethod for DropS24A8 { #[inline(never)] fn m0(&self) -> usize { 25 } }
#[inline(never)] pub fn unsize_vt1_d1_s24_a8(x: &DropS24A8) -> &dyn OneMethod { x }
impl OneMethod for DropS32A8 { #[inline(never)] fn m0(&self) -> usize { 33 } }
#[inline(never)] pub fn unsize_vt1_d1_s32_a8(x: &DropS32A8) -> &dyn OneMethod { x }
impl OneMethod for DropS336A8 { #[inline(never)] fn m0(&self) -> usize { 337 } }
#[inline(never)] pub fn unsize_vt1_d1_s336_a8(x: &DropS336A8) -> &dyn OneMethod { x }
impl OneMethod for DropS40A8 { #[inline(never)] fn m0(&self) -> usize { 41 } }
#[inline(never)] pub fn unsize_vt1_d1_s40_a8(x: &DropS40A8) -> &dyn OneMethod { x }
impl OneMethod for DropS552A8 { #[inline(never)] fn m0(&self) -> usize { 553 } }
#[inline(never)] pub fn unsize_vt1_d1_s552_a8(x: &DropS552A8) -> &dyn OneMethod { x }
impl OneMethod for DropS6864A8 { #[inline(never)] fn m0(&self) -> usize { 6865 } }
#[inline(never)] pub fn unsize_vt1_d1_s6864_a8(x: &DropS6864A8) -> &dyn OneMethod { x }
impl OneMethod for DropS8A8 { #[inline(never)] fn m0(&self) -> usize { 9 } }
#[inline(never)] pub fn unsize_vt1_d1_s8_a8(x: &DropS8A8) -> &dyn OneMethod { x }
impl TwoMethods for CopyS8A8 { #[inline(never)] fn m0(&self) -> usize { 9 } #[inline(never)] fn m1(&self) -> usize { 10 } }
#[inline(never)] pub fn unsize_vt2_d0_s8_a8(x: &CopyS8A8) -> &dyn TwoMethods { x }
impl TwoMethods for DropS32A8 { #[inline(never)] fn m0(&self) -> usize { 33 } #[inline(never)] fn m1(&self) -> usize { 34 } }
#[inline(never)] pub fn unsize_vt2_d1_s32_a8(x: &DropS32A8) -> &dyn TwoMethods { x }
impl TwoMethods for DropS48A8 { #[inline(never)] fn m0(&self) -> usize { 49 } #[inline(never)] fn m1(&self) -> usize { 50 } }
#[inline(never)] pub fn unsize_vt2_d1_s48_a8(x: &DropS48A8) -> &dyn TwoMethods { x }
impl ThreeMethods for CopyS0A1 { #[inline(never)] fn m0(&self) -> usize { 1 } #[inline(never)] fn m1(&self) -> usize { 2 } #[inline(never)] fn m2(&self) -> usize { 3 } }
#[inline(never)] pub fn unsize_vt3_d0_s0_a1(x: &CopyS0A1) -> &dyn ThreeMethods { x }
impl ThreeMethods for CopyS24A8 { #[inline(never)] fn m0(&self) -> usize { 25 } #[inline(never)] fn m1(&self) -> usize { 26 } #[inline(never)] fn m2(&self) -> usize { 27 } }
#[inline(never)] pub fn unsize_vt3_d0_s24_a8(x: &CopyS24A8) -> &dyn ThreeMethods { x }
impl ThreeMethods for CopyS8A8 { #[inline(never)] fn m0(&self) -> usize { 9 } #[inline(never)] fn m1(&self) -> usize { 10 } #[inline(never)] fn m2(&self) -> usize { 11 } }
#[inline(never)] pub fn unsize_vt3_d0_s8_a8(x: &CopyS8A8) -> &dyn ThreeMethods { x }
impl ThreeMethods for DropS112A8 { #[inline(never)] fn m0(&self) -> usize { 113 } #[inline(never)] fn m1(&self) -> usize { 114 } #[inline(never)] fn m2(&self) -> usize { 115 } }
#[inline(never)] pub fn unsize_vt3_d1_s112_a8(x: &DropS112A8) -> &dyn ThreeMethods { x }
impl ThreeMethods for DropS32A8 { #[inline(never)] fn m0(&self) -> usize { 33 } #[inline(never)] fn m1(&self) -> usize { 34 } #[inline(never)] fn m2(&self) -> usize { 35 } }
#[inline(never)] pub fn unsize_vt3_d1_s32_a8(x: &DropS32A8) -> &dyn ThreeMethods { x }
impl ThreeMethods for DropS48A8 { #[inline(never)] fn m0(&self) -> usize { 49 } #[inline(never)] fn m1(&self) -> usize { 50 } #[inline(never)] fn m2(&self) -> usize { 51 } }
#[inline(never)] pub fn unsize_vt3_d1_s48_a8(x: &DropS48A8) -> &dyn ThreeMethods { x }

// ============================================================================
// 6. .data registrable objects (LazyLock, named LazyLock, DefaultCallsite)
// ============================================================================

#[inline(never)] fn init_lazy_u64() -> u64 { 0 }
pub static LAZY_LOCK_16: LazyLock<u64> = LazyLock::new(init_lazy_u64);

#[inline(never)] fn init_lazy_16() -> [u8; 16] { [0u8; 16] }
pub static LAZY_LOCK_24: LazyLock<[u8; 16]> = LazyLock::new(init_lazy_16);

#[inline(never)] fn init_lazy_40() -> [u8; 40] { [0u8; 40] }
pub static LAZY_LOCK_48: LazyLock<[u8; 40]> = LazyLock::new(init_lazy_40);

#[inline(never)] fn init_lazy_616() -> [u8; 616] { [0u8; 616] }
pub static LAZY_LOCK_624: LazyLock<[u8; 616]> = LazyLock::new(init_lazy_616);

#[repr(C)]
pub struct NamedLazy72 {
    pub init: fn() -> u64,
    pub name: &'static str,
    pub body: [u8; 40],
    pub once_state: AtomicUsize,
}
const _: () = assert!(core::mem::size_of::<NamedLazy72>() == 72);
pub static NAMED_LAZY_72_9: NamedLazy72 = NamedLazy72 { init: init_lazy_u64, name: "log_state", body: [0u8; 40], once_state: AtomicUsize::new(3) };
pub static NAMED_LAZY_72_22: NamedLazy72 = NamedLazy72 { init: init_lazy_u64, name: "crit_msg_n_occurrences", body: [0u8; 40], once_state: AtomicUsize::new(3) };
pub static NAMED_LAZY_72_14: NamedLazy72 = NamedLazy72 { init: init_lazy_u64, name: "crit_msg_state", body: [0u8; 40], once_state: AtomicUsize::new(3) };

static CALLSITE_META_ANCHOR: u8 = 0x02;
#[repr(C)]
pub struct DefaultCallsite24 {
    pub meta: &'static u8,
    pub next: AtomicUsize,
    pub interest: AtomicU8,
}
const _: () = assert!(core::mem::size_of::<DefaultCallsite24>() == 24);
pub static CALLSITE_24: DefaultCallsite24 = DefaultCallsite24 {
    meta: &CALLSITE_META_ANCHOR,
    next: AtomicUsize::new(0),
    interest: AtomicU8::new(0xff),
};

// ============================================================================
// 7. Rule-4 pointer-only .data.rel.ro shapes (audited in records.json, excluded from shard)
// ============================================================================

thread_local! {
    pub static LOCAL_SEED: Cell<(u64, u64)> = const { Cell::new((0, 0)) };
}
#[inline(never)] pub fn read_local_seed() -> (u64, u64) { LOCAL_SEED.with(|c| c.get()) }
pub static LOCAL_KEY_INNER: fn() -> (u64, u64) = read_local_seed;

static PTR_ANCHOR: u8 = 0x41;
pub static STR_PTR_TABLE_4: [&'static u8; 4] = [&PTR_ANCHOR; 4];
pub static STR_PTR_TABLE_13: [&'static u8; 13] = [&PTR_ANCHOR; 13];
#[inline(never)] fn fp_0() {}
#[inline(never)] fn fp_1() {}
#[inline(never)] fn fp_2() {}
#[inline(never)] fn fp_3() {}
pub static FN_PTR_TABLE_4: [fn(); 4] = [fp_0, fp_1, fp_2, fp_3];

#[inline(never)]
pub fn touch_all() -> usize {
    let mut acc = 0u64;
    acc = acc
        .wrapping_add(SIMD_OBSERVER_MASK[0] as u64)
        .wrapping_add(SIMD_COLON_16[0] as u64)
        .wrapping_add(F64_PAIR_4_8[0].to_bits())
        .wrapping_add(SIMD_SLASH_8_ZERO_8[0] as u64)
        .wrapping_add(F64_PAIR_1_2[0].to_bits())
        .wrapping_add(SIMD_COLON_8_ZERO_8[0] as u64)
        .wrapping_add(U64_LEN_LEVEL_4[0] as u64)
        .wrapping_add(F64_1E_NEG_9.to_bits())
        .wrapping_add(F64_BACKOFF_3[0].to_bits())
        .wrapping_add(U64_LEN_CRATE_DEBUG_13[0] as u64)
        .wrapping_add(U64_LEN_CRATE_LOWER_13[0] as u64)
        .wrapping_add(U8_ONE as u64)
        .wrapping_add(RODATA_STRINGS.len() as u64)
        .wrapping_add(STR_SLICE_2.len() as u64)
        .wrapping_add(STR_SLICE_4.len() as u64)
        .wrapping_add(STR_SLICE_11.len() as u64)
        .wrapping_add(STR_SLICE_12.len() as u64)
        .wrapping_add(STR_SLICE_19.len() as u64)
        .wrapping_add(STR_SLICE_34.len() as u64)
        .wrapping_add(STR_SLICE_42.len() as u64)
        .wrapping_add(EMPTY_RAW_TABLE.ctrl[0] as u64)
        .wrapping_add(TRACING_META_120.level as u64)
        .wrapping_add(*LAZY_LOCK_16)
        .wrapping_add(LAZY_LOCK_24[0] as u64)
        .wrapping_add(LAZY_LOCK_48[0] as u64)
        .wrapping_add(LAZY_LOCK_624[0] as u64)
        .wrapping_add(NAMED_LAZY_72_9.name.len() as u64)
        .wrapping_add(NAMED_LAZY_72_22.name.len() as u64)
        .wrapping_add(NAMED_LAZY_72_14.name.len() as u64)
        .wrapping_add(*CALLSITE_24.meta as u64)
        .wrapping_add((LOCAL_KEY_INNER)().0)
        .wrapping_add(*STR_PTR_TABLE_4[0] as u64)
        .wrapping_add(*STR_PTR_TABLE_13[0] as u64)
        .wrapping_add((FN_PTR_TABLE_4[0] as usize) as u64);
    acc = acc.wrapping_add(rel_lookup_00(&RelEnum00::V0).len() as u64);
    acc = acc.wrapping_add(rel_lookup_01(&RelEnum01::V0).len() as u64);
    acc = acc.wrapping_add(rel_lookup_02(&RelEnum02::V0).len() as u64);
    acc = acc.wrapping_add(rel_lookup_03(&RelEnum03::V0).len() as u64);
    acc = acc.wrapping_add(rel_lookup_04(&RelEnum04::V0).len() as u64);
    acc = acc.wrapping_add(rel_lookup_05(&RelEnum05::V0).len() as u64);
    acc = acc.wrapping_add(rel_lookup_06(&RelEnum06::V0).len() as u64);
    acc = acc.wrapping_add(rel_lookup_07(&RelEnum07::V0).len() as u64);
    acc = acc.wrapping_add(rel_lookup_08(&RelEnum08::V0).len() as u64);
    acc as usize
}
