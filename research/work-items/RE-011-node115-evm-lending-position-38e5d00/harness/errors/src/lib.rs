//! Stand-in node error and precompile halt conversion (`0x3d4eb60`, `0x46de430`).
#![forbid(unsafe_code)]
use std::borrow::Cow;
use std::fmt;

/// Observed lending error sub-tag (`0` on missing reserve/position).
#[derive(Debug, Clone, Copy)]
#[repr(u8)]
pub enum BoleError {
    Missing = 0,
    Other = 1,
}

/// Stand-in for the node error; tags `0xf1` and `0xfa`, 112-byte size, and
/// 16-byte alignment are observed. Other variants exist only for layout/drop glue.
#[derive(Debug)]
#[repr(u16)]
pub enum NodeError {
    Text(String) = 0,
    Boxed(Box<(String, NodeError)>) = 2,
    Pair(String, String) = 3,
    List(Vec<NodeError>) = 4,
    Wide([u128; 6]) = 5,
    UnknownPerpAsset(u64) = 0x64,
    UnknownSpotAsset(u64) = 0x66,
    Bole(BoleError) = 0xf1,
    UnknownToken(u64) = 0xfa,
    MissingIndex = 0x156,
    NotSpotAsset = 0x195,
    Last = 0x1a1,
}
const _: () = assert!(size_of::<NodeError>() == 112 && align_of::<NodeError>() == 16);

impl From<BoleError> for NodeError {
    fn from(error: BoleError) -> Self {
        Self::Bole(error)
    }
}

impl fmt::Display for NodeError {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

macro_rules! unit_halts {
    ($($name:ident)*) => {
        /// Layout of `PrecompileHalt` in revm-precompile: 35 unit variants, then `Other`.
        pub enum Halt { $($name,)* Other(Cow<'static, str>) }
    };
}
unit_halts!(
    OutOfGas U1 U2 U3 U4 U5 U6 U7 U8 U9 U10 U11 U12 U13 U14 U15 U16 U17 U18 U19 U20
    U21 U22 U23 U24 U25 U26 U27 U28 U29 U30 U31 U32 U33 U34
);

/// Stand-in for `0x46de430`; its body is not matched here.
#[inline(never)]
fn describe(error: &NodeError, trace: bool) -> String {
    let text = error.to_string();
    if trace {
        eprintln!("{text}");
    }
    text
}

impl From<NodeError> for Halt {
    fn from(error: NodeError) -> Self {
        Halt::Other(describe(&error, false).into())
    }
}

/// Keeps the `trace` argument of `describe` live.
#[inline(never)]
pub fn traced(error: &NodeError) -> String {
    describe(error, true)
}
