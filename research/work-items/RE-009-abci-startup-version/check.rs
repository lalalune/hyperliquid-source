//! RE-009 #3923. Compile-only probe for node #115. No storage or network implementation.
//! ext_* mark unreconstructed bodies. The signature element models stride and alignment only.
//! The metadata layout and inner type of the absent argument are inferred.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use anyhow::Result;
type Signature = [u64; 9];
#[allow(dead_code)]
pub struct SignedIndexedUpload {
    hvs: serde_json::Value,
    a: Vec<Signature>,
    b: Vec<Signature>,
}
#[allow(dead_code)]
pub struct Versions {
    hyperliquid_index: u64,
    metadata: NodeMetadata,
}
#[allow(dead_code)]
pub struct NodeMetadata {
    hv: u64,
    bh: [u8; 32],
}
unsafe extern "Rust" {
    fn ext_path(key: &&str) -> String;
    fn ext_read(path: &str, loc: &std::panic::Location<'static>) -> Result<SignedIndexedUpload>;
    fn ext_resolve(m: &SignedIndexedUpload, chain: u8, arg: Option<u64>) -> Result<Versions>;
}
#[inline(never)]
fn path(key: &&str) -> String {
    unsafe { ext_path(key) }
}
#[inline(never)]
fn read(p: &str, loc: &std::panic::Location<'static>) -> Result<SignedIndexedUpload> {
    unsafe { ext_read(p, loc) }
}
#[inline(never)]
fn resolve(m: &SignedIndexedUpload, chain: u8, arg: Option<u64>) -> Result<Versions> {
    unsafe { ext_resolve(m, chain, arg) }
}
#[unsafe(no_mangle)]
pub fn check(chain: u8, version: u64) -> Result<()> {
    let m = load()?;
    let word = resolve(&m, chain, None)?.metadata.hv;
    let state = version;
    let expected = word;
    if state != expected {
        Err(diagnostic(format_args!(
            "unexpected state hardfork version: {}, expected hardfork version: {}",
            state, expected
        )))
    } else {
        Ok(())
    }
}
const _: () = assert!(size_of::<SignedIndexedUpload>() == 120);
#[unsafe(no_mangle)]
pub fn keep() {
    std::hint::black_box(diagnostic as fn(std::fmt::Arguments) -> anyhow::Error);
    std::hint::black_box(path as fn(&&str) -> String);
    std::hint::black_box(
        read as fn(&str, &std::panic::Location<'static>) -> Result<SignedIndexedUpload>,
    );
    std::hint::black_box(resolve as fn(&SignedIndexedUpload, u8, Option<u64>) -> Result<Versions>);
}
#[inline(never)]
fn diagnostic(args: std::fmt::Arguments<'_>) -> anyhow::Error {
    if let Some(s) = args.as_str() {
        anyhow::Error::msg(s)
    } else {
        anyhow::Error::msg(args.to_string())
    }
}
#[inline]
fn load() -> Result<SignedIndexedUpload> {
    read(&path(&"node_metadata"), std::panic::Location::caller())
}

const _: () = {
    assert!(std::mem::offset_of!(SignedIndexedUpload, hvs) == 48);
    assert!(std::mem::offset_of!(SignedIndexedUpload, a) == 0);
    assert!(std::mem::offset_of!(SignedIndexedUpload, b) == 24);
    assert!(size_of::<Result<SignedIndexedUpload>>() == 120);
    assert!(std::mem::offset_of!(Versions, metadata) == 8);
    assert!(std::mem::offset_of!(NodeMetadata, hv) == 32);
    assert!(size_of::<Result<Versions>>() == 56);
};
