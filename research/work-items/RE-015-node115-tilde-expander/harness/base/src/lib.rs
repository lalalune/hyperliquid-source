//! Clean-room reconstruction of node 115 FDE 0x1564870 (699 B), the binary path selector (MIT).
//! Variant names Test/Debug/Release and Study/Live are read from the node's derived Debug impl at 0x156f110;
//! the payload type name (Profile) and Crate variant names are labels chosen here. Only Crate::Base == 0 matters.
use global_constants::STATIC_CONFIG;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Crate { Base, PeriBase, Infra, Live, Nexus, Trade, Nn, L1, Node, Peripheral, NetUtils, Db, EvmRpc }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BuildType { Test(Crate), Debug(Profile), Release(Profile) }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Profile { Study, Live }

impl BuildType {
    pub fn build_dir(self) -> &'static str {
        match self {
            BuildType::Debug(_) => "debug",
            BuildType::Release(_) => "release",
            _ => panic!("tried to get build_dir of {:?}, a bug?", self),
        }
    }
}

#[inline(never)]
pub fn binary_path(name: &str, build: BuildType) -> (String, bool) {
    if build == BuildType::Test(Crate::Base) {
        (name.to_string(), false)
    } else if name == "run-client" {
        (format!("{}/code/run-client", STATIC_CONFIG.cham_dir), false)
    } else {
        (awsb::aws_build_path(format!("{}/{}", build.build_dir(), name).as_str()), true)
    }
}
