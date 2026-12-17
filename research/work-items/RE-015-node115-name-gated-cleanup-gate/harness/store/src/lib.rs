#![forbid(unsafe_code)]
//! Clean-room node #115 rebuild of FDE 0x1563fc0..0x1564116 (342 B): the AwsName-gated removal of a directory (component storage, inferred).
//! Kind, OTHER, util::is_dir and the retry body are stand-ins; the gate, the call shapes and the AwsName set are what the node bytes fix.
//! retry must have a second caller that is reached from main (else LTO propagates its constant arguments) and must let the path reference escape.

use gc::{AwsName, STATIC_CONFIG};
use std::sync::LazyLock;

static OTHER: LazyLock<String> = LazyLock::new(|| String::from("other"));

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind { A, B, C }
impl From<u8> for Kind { fn from(x: u8) -> Self { match x { 0 => Kind::A, 1 => Kind::B, _ => Kind::C } } }

#[inline(never)]
fn retry<P: AsRef<std::path::Path> + std::fmt::Debug>(path: &P, what: &str, n: u64) -> anyhow::Result<()> {
    let mut last = None;
    for i in 0..3u64 {
        match std::fs::remove_dir(path) {
            Ok(()) => return Ok(()),
            Err(e) => { eprintln!("{} {:?} failed (try {} of {}): {}", what, path, i, n, e); last = Some(e); }
        }
    }
    Err(anyhow::anyhow!("{} {:?}: {:?}", what, path, last))
}

#[inline(never)]
pub fn remove_other(p: &String, n: u64) -> bool { retry(&p.as_str(), "remove_other", n).is_ok() }
#[inline(never)]
pub fn cleanup(kind: Kind, dir: String) {
    if kind == Kind::C && !matches!(STATIC_CONFIG.aws_name, AwsName::Ec | AwsName::NodeTestnet | AwsName::NodeTestnet3 | AwsName::SoloTestnet | AwsName::NvTestnet) {
        if util::is_dir(&dir) {
            let _ = retry(&dir.as_str(), "remove_dir", 0);
        }
        LazyLock::force(&OTHER);
    }
}
