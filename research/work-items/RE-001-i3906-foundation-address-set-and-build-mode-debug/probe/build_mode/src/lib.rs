#![forbid(unsafe_code)]
//! `BuildMode` Debug formatter (`0x156f110..0x156f383`, 627 B).
use crate_enum::Crate;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Mode {
    Study,
    Live,
}

#[cfg(not(feature = "control_rename_release"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BuildMode {
    Test(Crate),
    Debug(Mode),
    Release(Mode),
}

#[cfg(feature = "control_rename_release")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BuildMode {
    Test(Crate),
    Debug(Mode),
    Release2(Mode),
}

#[inline(never)]
pub fn fmt_bm(b: &BuildMode, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    core::fmt::Debug::fmt(b, f)
}

#[inline(never)]
pub fn bm_vtable(b: &BuildMode) -> &dyn core::fmt::Debug {
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_formats_all_variants_compact_and_alternate() {
        assert_eq!(format!("{:?}", BuildMode::Test(Crate::Base)), "Test(Base)");
        assert_eq!(format!("{:?}", BuildMode::Debug(Mode::Study)), "Debug(Study)");
        #[cfg(not(feature = "control_rename_release"))]
        {
            assert_eq!(format!("{:?}", BuildMode::Release(Mode::Live)), "Release(Live)");
            assert_eq!(
                format!("{:#?}", BuildMode::Release(Mode::Study)),
                "Release(
    Study,
)"
            );
        }
        assert_eq!(
            format!("{:#?}", BuildMode::Test(Crate::EvmRpc)),
            "Test(
    EvmRpc,
)"
        );
    }
}
