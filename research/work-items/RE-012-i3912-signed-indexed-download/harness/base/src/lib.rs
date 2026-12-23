//! Offline boundary of the signed artifact download. Nothing here runs a command, opens a file or a
//! socket, or checks a signature.
#[path = "../../../../../../src/node115-base/src/cadence.rs"]
pub mod cadence;
#[path = "../../../../../../src/node115-base/src/curl.rs"]
pub mod curl;
#[path = "../../../../../../src/node115-base/src/sleep_retry.rs"]
pub mod sleep_retry;

use std::hint::black_box;
use std::sync::LazyLock;

#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Chain { Local, Sandbox, Testnet, Mainnet }

/// A compact signature: two 256-bit words and the recovery value.
#[derive(serde::Deserialize)]
pub struct Signature { pub r: [u64; 4], pub s: [u64; 4], pub v: u64 }
pub use blake3::Hash;
pub fn blake3_hash(bytes: &[u8]) -> Hash {
    let mut hasher = blake3::Hasher::new();
    hasher.update(bytes);
    hasher.finalize()
}

/// Process settings; only the download override is read here.
#[repr(C)]
pub struct Settings { pub names: [String; 12], pub rest: [u64; 2], pub binaries_url: Option<String>, pub tail: [u64; 15] }
pub static SETTINGS: LazyLock<Settings> = LazyLock::new(|| black_box(None).unwrap());

pub struct Temp;
impl curl::Temporary for Temp {
    #[inline(never)]
    fn suffix() -> String { black_box(String::new as fn() -> String)() }
    #[inline(never)]
    fn remove(path: &str) -> anyhow::Result<bool> { black_box(|_: &str| Ok(false))(path) }
}
#[inline(never)]
pub fn output(prepared: curl::Prepared<Temp>, name: &str) -> anyhow::Result<String> { prepared.output_with(name, read) }
#[inline(never)]
fn read(spec: curl::WaitSpec) -> anyhow::Result<String> {
    black_box(spec);
    if black_box(false) { panic!() }
    black_box(Ok(String::new()))
}

/// Stand-ins for the two quorum checks. They only visit their inputs, but are long enough not to be
/// imported into the caller, like the real ones.
macro_rules! check { ($name:ident, $salt:literal) => {
#[inline(never)]
pub fn $name(chain: Chain, signatures: &[Signature], hash: Hash) -> bool {
    let mut seen = black_box(vec![String::from($salt)]);
    for signature in signatures {
        seen.push(format!("{:?} {:?} {} {}", signature.r, signature.s, signature.v, hash));
    }
    seen.sort();
    seen.dedup();
    black_box(chain) == Chain::Local || seen.len() > black_box(1)
}
} }
check!(enough_a, "a");
check!(enough_b, "b");
