//! Offline boundary of the active-index request. Nothing here runs a command, opens a file or a socket. MIT.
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
