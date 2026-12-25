#![forbid(unsafe_code)]
//! Workspace crate enum (`0x1534270..0x153429f`, 13 variants).

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Crate {
    Base,
    PeriBase,
    Infra,
    Live,
    Nexus,
    Trade,
    Nn,
    L1,
    Node,
    Peripheral,
    NetUtils,
    Db,
    EvmRpc,
}

#[inline(never)]
pub fn fmt_crate_ref(c: &Crate, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    core::fmt::Debug::fmt(&c, f)
}
