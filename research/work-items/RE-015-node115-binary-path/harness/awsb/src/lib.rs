//! Stand-in for the crate whose code the aws_build arm of node 115 0x1564870 inlines (MIT).
//! It is a separate crate on purpose: that arm uses its own STATIC_CONFIG force vtable (0x63fc070) and its own
//! <String as Display> copy (0x14fcb40), unlike the run-client arm of the same function (0x63fe308, 0x155c6e0).
use global_constants::STATIC_CONFIG;

pub fn aws_build_path<S: std::fmt::Display>(sub: S) -> String {
    format!("{}/aws_build/{}", STATIC_CONFIG.cham_dir, sub)
}
