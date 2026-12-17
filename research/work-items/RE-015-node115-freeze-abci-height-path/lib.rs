#![forbid(unsafe_code)]
//! Clean-room node #115 reconstruction of one STATIC_CONFIG consumer FDE:
//! 0x5620340..0x56203bb (123 B): format!("{}/hyperliquid_data/freeze_abci_height", STATIC_CONFIG.cham_dir)
//! Type definitions are copied unchanged from RE-015-i3909-static-config-factor-and-predicates/lib.rs.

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

/// Matches 0x5620340..0x56203bb (123 B).
#[inline(never)]
pub fn freeze_abci_height_path() -> String {
    format!("{}/hyperliquid_data/freeze_abci_height", STATIC_CONFIG.cham_dir)
}
