// Headers-only stand-in: same cfg as the real build on x86_64-unknown-linux-gnu, no C code.
fn main() { println!("cargo:rustc-cfg=prefixed"); println!("cargo:rerun-if-changed=build.rs"); }
