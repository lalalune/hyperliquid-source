//! Callers, one per instance, in modules of their own.
pub fn keep() -> usize {
    a::secrets as usize ^ a::count as usize ^ b::acks as usize ^ b::ignores as usize ^ c::unit as usize ^ c::kind as usize
        ^ d::text as usize ^ d::mark as usize ^ e::acks as usize ^ crate::stamp::next as usize ^ e::one as usize ^ e::two as usize ^ e::ignores as usize ^ f::rmp as usize ^ f::json as usize
        ^ f::lz4 as usize ^ f::dirs as usize ^ f::tmp as usize ^ crate::others::rename_quiet as usize ^ crate::others::set_quiet as usize
}
pub mod a {
    use crate::{api_secrets::ApiSecrets, fu};
    #[inline(never)]
    pub fn secrets(p: &str) -> anyhow::Result<Option<ApiSecrets>> { fu::read_optional(p) }
    #[inline(never)]
    pub fn count(p: &str) -> usize { fu::read_or_default::<usize>(p).max(1) }
}
pub mod b {
    use crate::{crit_msg::*, fu};
    #[inline(never)]
    pub fn acks(v: &BugAlertAcks, p: &str) -> anyhow::Result<()> { fu::write_typed(v, p) }
    #[inline(never)]
    pub fn ignores(v: &CritMsgIgnores, p: &str) -> anyhow::Result<()> { fu::write_typed(v, p) }
}
pub mod c {
    use crate::fu;
    use serde::Serialize;
    /// Request kinds by their serde names.
    #[derive(Serialize)]
    pub enum K {
        #[serde(rename = "lrch")]
        Lrch,
        #[serde(rename = "vs")]
        Vs,
        #[serde(rename = "hb")]
        Hb,
        #[serde(rename = "hbm")]
        Hbm,
    }
    #[inline(never)]
    pub fn unit(p: &str) -> anyhow::Result<()> { fu::write_typed(&(), p) }
    #[inline(never)]
    pub fn kind(v: &K, p: &str) -> anyhow::Result<()> { fu::write_typed(v, p) }
}
pub mod d {
    use crate::fu;
    #[inline(never)]
    pub fn text(v: &String, p: &str) -> anyhow::Result<()> { fu::write_typed(v, p) }
    #[inline(never)]
    pub fn mark(p: &str) -> anyhow::Result<()> { fu::touch(p) }
}
pub mod e {
    use crate::{crit_msg::*, fu};
    #[inline(never)]
    pub fn one(v: &BugAlertAck, p: &str) -> anyhow::Result<()> { fu::write_typed(v, p) }
    #[inline(never)]
    pub fn two(v: &Ignore, p: &str) -> anyhow::Result<()> { fu::write_typed(v, p) }
    #[inline(never)]
    pub fn acks(p: &str) -> anyhow::Result<BugAlertAcks> { fu::read_typed(p) }
    #[inline(never)]
    pub fn ignores(p: &str) -> anyhow::Result<CritMsgIgnores> { fu::read_typed(p) }
}
pub mod f {
    use std::path::Path;
    #[inline(never)]
    pub fn rmp(p: &str) -> bool { Path::new(p).extension().is_some_and(|e| e.eq_ignore_ascii_case("rmp")) }
    #[inline(never)]
    pub fn json(p: &str) -> bool { Path::new(p).extension().is_some_and(|e| e.eq_ignore_ascii_case("json")) }
    #[inline(never)]
    pub fn lz4(p: &str) -> bool { Path::new(p).extension().is_some_and(|e| e.eq_ignore_ascii_case("lz4")) }
    #[inline(never)]
    pub fn dirs(p: &str) -> anyhow::Result<()> { crate::fu::ensure_dirs(p) }
    #[inline(never)]
    pub fn tmp(p: &str) -> String { crate::fu::tmp_path(p) }
}
