#![forbid(unsafe_code)]
//! Clean-room node #115 reconstruction of two `STATIC_CONFIG.aws_name` consumer FDEs:
//! - `0x15474d0..0x1547529` (89 B): `STATIC_CONFIG.aws_name` -> `.rodata` `0x4671d0` 79-entry `f64` factor lookup
//! - `0x1568d80..0x1568dd6` (86 B): `STATIC_CONFIG.aws_name` -> `(2u8, !matches!(aws_name, ScratchDummy | ScratchCron))`

use std::sync::LazyLock;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum AwsName {
    Ec = 0, DummyTokyo = 1, DummyTokyo2 = 2, GaOnchain = 3, GbOnchain = 4,
    NodeTestnet = 5, NodeTestnet2 = 6, NodeTestnet3 = 7, NodeTestnet4 = 8,
    Ea = 9, Ea2 = 10, Ea3 = 11, EaMm = 12, EaTx = 13,
    HeavyTestnet = 14, HeavyMainnet = 15, Eb = 16, Ed = 17, Ee = 18,
    SoloTestnet = 19, SoloMainnet = 20, LockerTestnet = 21, LockerMainnet = 22,
    RpcTestnet = 23, RpcSandbox = 24, RpcMainnet = 25, RpcMainnet2 = 26,
    Sa = 27, Sb = 28, Sc = 29, Sd = 30, WebSandbox = 31, SoloSandbox = 32,
    NvTestnet = 33, NvTestnet2 = 34, NvMainnet = 35, NvMainnet2 = 36, NvMainnet3 = 37,
    JoinMainnet = 38, DummyNv = 39,
    FBinSpot = 40, FBinSpot2 = 41, FBinSpot3 = 42, FBinSpot4 = 43,
    FBinSpot5 = 44, FBinSpot6 = 45, FBinSpot7 = 46, FBinSpot8 = 47,
    FBinPerp = 48, FBinPerp2 = 49,
    FOkexSpot = 50, FOkexSpot2 = 51, FOkexPerp = 52,
    FHuobiSpot = 53, FHuobiSpot2 = 54, FHuobiSpot3 = 55, FHuobiSpot4 = 56,
    FHuobiPi = 57, FHuobiPerp = 58,
    FCobSpot = 59, FKraSpot = 60, FBybitSpot = 61,
    ScratchDummy = 62, ScratchCron = 63, OBinSpot = 64, FHlPerp = 65,
    GaHlPerp = 66, GaHlPerp2 = 67, GaHlPerp3 = 68,
    GbHlPerp = 69, GbHlPerp2 = 70, GbHlPerp3 = 71,
    GcHlPerp = 72, GcHlPerp2 = 73,
    GdHlPerp = 74, GdHlPerp2 = 75,
    GsHlPerp = 76, EaHlPerp = 77, EbHlPerp = 78,
}

pub struct StaticConfig {
    pub home_dir: String,
    pub cham_dir: String,
    pub code_dir: String,
    pub aws_name: AwsName,
}

#[inline(never)]
fn init_static_config() -> StaticConfig {
    StaticConfig {
        home_dir: String::new(),
        cham_dir: String::new(),
        code_dir: String::new(),
        aws_name: AwsName::NvTestnet,
    }
}

pub static STATIC_CONFIG: LazyLock<StaticConfig> = LazyLock::new(init_static_config);

/// Matches `0x15474d0..0x1547529` (89 B): `STATIC_CONFIG.aws_name` -> 79-entry `f64` factor table (`0x4671d0`).
#[inline(never)]
pub fn aws_name_scheduled_factor() -> f64 {
    const FACTORS: [f64; 79] = [
        5.0, 1.0, 1.0, 5.0, 5.0, 5.0, 5.0, 5.0, 5.0, 1.0,
        1.0, 1.0, 1.0, 1.0, 5.0, 1.0, 1.0, 5.0, 1.0, 5.0,
        1.0, 5.0, 1.0, 5.0, 5.0, 1.0, 1.0, 5.0, 5.0, 5.0,
        5.0, 5.0, 5.0, 5.0, 5.0, 1.0, 1.0, 1.0, 1.0, 5.0,
        5.0, 5.0, 5.0, 5.0, 5.0, 5.0, 5.0, 5.0, 5.0, 5.0,
        5.0, 5.0, 5.0, 5.0, 5.0, 5.0, 5.0, 5.0, 5.0, 5.0,
        5.0, 5.0, 5.0, 5.0, 5.0, 5.0, 5.0, 5.0, 5.0, 5.0,
        5.0, 5.0, 5.0, 5.0, 5.0, 5.0, 5.0, 5.0, 5.0,
    ];
    FACTORS[STATIC_CONFIG.aws_name as usize]
}

/// Matches `0x1568d80..0x1568dd6` (86 B): returns `(2, !matches!(STATIC_CONFIG.aws_name, ScratchDummy | ScratchCron))`.
#[inline(never)]
pub fn aws_name_is_not_scratch() -> (u8, bool) {
    let not_scratch = !matches!(
        STATIC_CONFIG.aws_name,
        AwsName::ScratchDummy | AwsName::ScratchCron
    );
    (2, not_scratch)
}
