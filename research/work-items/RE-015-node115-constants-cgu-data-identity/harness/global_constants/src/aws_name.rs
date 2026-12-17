#![forbid(unsafe_code)]
use serde::Deserialize;
use std::fmt;
use std::fs;
use std::str::FromStr;
use crate::static_config::{cham_dir, home_dir};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VariantNotFound;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize)]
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

impl fmt::Display for AwsName {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ec => f.pad("Ec"), Self::DummyTokyo => f.pad("DummyTokyo"),
            Self::DummyTokyo2 => f.pad("DummyTokyo2"), Self::GaOnchain => f.pad("GaOnchain"),
            Self::GbOnchain => f.pad("GbOnchain"), Self::NodeTestnet => f.pad("NodeTestnet"),
            Self::NodeTestnet2 => f.pad("NodeTestnet2"), Self::NodeTestnet3 => f.pad("NodeTestnet3"),
            Self::NodeTestnet4 => f.pad("NodeTestnet4"), Self::Ea => f.pad("Ea"),
            Self::Ea2 => f.pad("Ea2"), Self::Ea3 => f.pad("Ea3"),
            Self::EaMm => f.pad("EaMm"), Self::EaTx => f.pad("EaTx"),
            Self::HeavyTestnet => f.pad("HeavyTestnet"), Self::HeavyMainnet => f.pad("HeavyMainnet"),
            Self::Eb => f.pad("Eb"), Self::Ed => f.pad("Ed"), Self::Ee => f.pad("Ee"),
            Self::SoloTestnet => f.pad("SoloTestnet"), Self::SoloMainnet => f.pad("SoloMainnet"),
            Self::LockerTestnet => f.pad("LockerTestnet"), Self::LockerMainnet => f.pad("LockerMainnet"),
            Self::RpcTestnet => f.pad("RpcTestnet"), Self::RpcSandbox => f.pad("RpcSandbox"),
            Self::RpcMainnet => f.pad("RpcMainnet"), Self::RpcMainnet2 => f.pad("RpcMainnet2"),
            Self::Sa => f.pad("Sa"), Self::Sb => f.pad("Sb"),
            Self::Sc => f.pad("Sc"), Self::Sd => f.pad("Sd"),
            Self::WebSandbox => f.pad("WebSandbox"), Self::SoloSandbox => f.pad("SoloSandbox"),
            Self::NvTestnet => f.pad("NvTestnet"), Self::NvTestnet2 => f.pad("NvTestnet2"),
            Self::NvMainnet => f.pad("NvMainnet"), Self::NvMainnet2 => f.pad("NvMainnet2"),
            Self::NvMainnet3 => f.pad("NvMainnet3"), Self::JoinMainnet => f.pad("JoinMainnet"),
            Self::DummyNv => f.pad("DummyNv"),
            Self::FBinSpot => f.pad("FBinSpot"), Self::FBinSpot2 => f.pad("FBinSpot2"),
            Self::FBinSpot3 => f.pad("FBinSpot3"), Self::FBinSpot4 => f.pad("FBinSpot4"),
            Self::FBinSpot5 => f.pad("FBinSpot5"), Self::FBinSpot6 => f.pad("FBinSpot6"),
            Self::FBinSpot7 => f.pad("FBinSpot7"), Self::FBinSpot8 => f.pad("FBinSpot8"),
            Self::FBinPerp => f.pad("FBinPerp"), Self::FBinPerp2 => f.pad("FBinPerp2"),
            Self::FOkexSpot => f.pad("FOkexSpot"), Self::FOkexSpot2 => f.pad("FOkexSpot2"),
            Self::FOkexPerp => f.pad("FOkexPerp"),
            Self::FHuobiSpot => f.pad("FHuobiSpot"), Self::FHuobiSpot2 => f.pad("FHuobiSpot2"),
            Self::FHuobiSpot3 => f.pad("FHuobiSpot3"), Self::FHuobiSpot4 => f.pad("FHuobiSpot4"),
            Self::FHuobiPi => f.pad("FHuobiPi"), Self::FHuobiPerp => f.pad("FHuobiPerp"),
            Self::FCobSpot => f.pad("FCobSpot"), Self::FKraSpot => f.pad("FKraSpot"),
            Self::FBybitSpot => f.pad("FBybitSpot"),
            Self::ScratchDummy => f.pad("ScratchDummy"), Self::ScratchCron => f.pad("ScratchCron"),
            Self::OBinSpot => f.pad("OBinSpot"), Self::FHlPerp => f.pad("FHlPerp"),
            Self::GaHlPerp => f.pad("GaHlPerp"), Self::GaHlPerp2 => f.pad("GaHlPerp2"),
            Self::GaHlPerp3 => f.pad("GaHlPerp3"),
            Self::GbHlPerp => f.pad("GbHlPerp"), Self::GbHlPerp2 => f.pad("GbHlPerp2"),
            Self::GbHlPerp3 => f.pad("GbHlPerp3"),
            Self::GcHlPerp => f.pad("GcHlPerp"), Self::GcHlPerp2 => f.pad("GcHlPerp2"),
            Self::GdHlPerp => f.pad("GdHlPerp"), Self::GdHlPerp2 => f.pad("GdHlPerp2"),
            Self::GsHlPerp => f.pad("GsHlPerp"), Self::EaHlPerp => f.pad("EaHlPerp"),
            Self::EbHlPerp => f.pad("EbHlPerp"),
        }
    }
}

impl FromStr for AwsName {
    type Err = VariantNotFound;
    #[inline(never)]
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let v = match s {
            "Ec" => Self::Ec, "DummyTokyo" => Self::DummyTokyo, "DummyTokyo2" => Self::DummyTokyo2,
            "GaOnchain" => Self::GaOnchain, "GbOnchain" => Self::GbOnchain,
            "NodeTestnet" => Self::NodeTestnet, "NodeTestnet2" => Self::NodeTestnet2,
            "NodeTestnet3" => Self::NodeTestnet3, "NodeTestnet4" => Self::NodeTestnet4,
            "Ea" => Self::Ea, "Ea2" => Self::Ea2, "Ea3" => Self::Ea3, "EaMm" => Self::EaMm, "EaTx" => Self::EaTx,
            "HeavyTestnet" => Self::HeavyTestnet, "HeavyMainnet" => Self::HeavyMainnet,
            "Eb" => Self::Eb, "Ed" => Self::Ed, "Ee" => Self::Ee,
            "SoloTestnet" => Self::SoloTestnet, "SoloMainnet" => Self::SoloMainnet,
            "LockerTestnet" => Self::LockerTestnet, "LockerMainnet" => Self::LockerMainnet,
            "RpcTestnet" => Self::RpcTestnet, "RpcSandbox" => Self::RpcSandbox,
            "RpcMainnet" => Self::RpcMainnet, "RpcMainnet2" => Self::RpcMainnet2,
            "Sa" => Self::Sa, "Sb" => Self::Sb, "Sc" => Self::Sc, "Sd" => Self::Sd,
            "WebSandbox" => Self::WebSandbox, "SoloSandbox" => Self::SoloSandbox,
            "NvTestnet" => Self::NvTestnet, "NvTestnet2" => Self::NvTestnet2,
            "NvMainnet" => Self::NvMainnet, "NvMainnet2" => Self::NvMainnet2, "NvMainnet3" => Self::NvMainnet3,
            "JoinMainnet" => Self::JoinMainnet, "DummyNv" => Self::DummyNv,
            "FBinSpot" => Self::FBinSpot, "FBinSpot2" => Self::FBinSpot2, "FBinSpot3" => Self::FBinSpot3,
            "FBinSpot4" => Self::FBinSpot4, "FBinSpot5" => Self::FBinSpot5, "FBinSpot6" => Self::FBinSpot6,
            "FBinSpot7" => Self::FBinSpot7, "FBinSpot8" => Self::FBinSpot8,
            "FBinPerp" => Self::FBinPerp, "FBinPerp2" => Self::FBinPerp2,
            "FOkexSpot" => Self::FOkexSpot, "FOkexSpot2" => Self::FOkexSpot2, "FOkexPerp" => Self::FOkexPerp,
            "FHuobiSpot" => Self::FHuobiSpot, "FHuobiSpot2" => Self::FHuobiSpot2,
            "FHuobiSpot3" => Self::FHuobiSpot3, "FHuobiSpot4" => Self::FHuobiSpot4,
            "FHuobiPi" => Self::FHuobiPi, "FHuobiPerp" => Self::FHuobiPerp,
            "FCobSpot" => Self::FCobSpot, "FKraSpot" => Self::FKraSpot, "FBybitSpot" => Self::FBybitSpot,
            "ScratchDummy" => Self::ScratchDummy, "ScratchCron" => Self::ScratchCron,
            "OBinSpot" => Self::OBinSpot, "FHlPerp" => Self::FHlPerp,
            "GaHlPerp" => Self::GaHlPerp, "GaHlPerp2" => Self::GaHlPerp2, "GaHlPerp3" => Self::GaHlPerp3,
            "GbHlPerp" => Self::GbHlPerp, "GbHlPerp2" => Self::GbHlPerp2, "GbHlPerp3" => Self::GbHlPerp3,
            "GcHlPerp" => Self::GcHlPerp, "GcHlPerp2" => Self::GcHlPerp2,
            "GdHlPerp" => Self::GdHlPerp, "GdHlPerp2" => Self::GdHlPerp2,
            "GsHlPerp" => Self::GsHlPerp, "EaHlPerp" => Self::EaHlPerp, "EbHlPerp" => Self::EbHlPerp,
            _ => return Err(VariantNotFound),
        };
        Ok(v)
    }
}

#[inline(never)]
pub fn aws_name_path() -> String {
    let home = home_dir();
    let cham = cham_dir(&home);
    format!("{cham}/aws_name")
}






































































impl AwsName {

    pub fn for_chain(chain: crate::Chain) -> AwsName {
        use crate::Chain;
        let aws_name = crate::STATIC_CONFIG.aws_name;
        match chain {
            Chain::Local => unimplemented!(),
            _ => aws_name,
        }
    }
}











































































#[inline(never)]
pub fn read_aws_name_fallback() -> AwsName {
       fs::read_to_string(aws_name_path()).unwrap().trim().parse().unwrap()
}
