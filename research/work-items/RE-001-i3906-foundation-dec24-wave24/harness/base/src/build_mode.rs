//! Build selection and the binary path it selects (0x1564870), stand-in body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Crate { Base, PeriBase, Infra, Live, Nexus, Trade, Nn, L1, Node, Peripheral, NetUtils, Db, EvmRpc }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Profile { Study, Live }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BuildType { Test(Crate), Debug(Profile), Release(Profile) }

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
        (format!("{}/code/run-client", name), false)
    } else {
        (format!("aws_build/{}/{}", build.build_dir(), name), true)
    }
}
