//! Rebuild of node 115 FDE 0x154abf0 (aws_profile, our name) over a stand-in for the base api_secrets LazyLock
//! (node cell 0x64f0210, 448-byte payload, Once at +0x1c0; layout in RE-001-node115-foundation-settings).
//! Only the optional string at +0x100 is modelled; repr(C) pins it there. The other fields are padding.
use crate::build_mode::build_mode;
use std::sync::LazyLock;

#[repr(C)]
pub struct ApiSecrets {
    pub head: [u64; 32],
    pub aws_profile: Option<String>,
    pub rest: [u64; 21],
}

pub static API_SECRETS: LazyLock<ApiSecrets> =
    LazyLock::new(|| ApiSecrets { head: [0; 32], aws_profile: std::hint::black_box(None), rest: [0; 21] });

#[inline(never)]
pub fn aws_profile() -> Option<String> {
    let profile = API_SECRETS.aws_profile.clone();
    if profile.is_none() {
        build_mode();
    }
    profile
}
