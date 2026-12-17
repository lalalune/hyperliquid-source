//! Stand-ins for the node's database hub, configuration
//! and hash file reader. Layouts and call edges
//! follow the target; bodies are not recovered.
use std::hint::black_box as keep;
use std::sync::{Arc, LazyLock};

pub fn opaque<T>(input: impl Sized) -> T {
    keep(&input);
    let value = keep(std::ptr::null::<T>());
    assert!(!value.is_null());
    // Copying from an opaque pointer keeps the caller's return slot uncaptured.
    unsafe { value.read() }
}

/// 0x810 bytes.
pub struct LtHash {
    pub lanes: [u16; 1024],
    pub counters: [u64; 2],
}

pub struct LtHashes {
    pub accounts: LtHash,
    pub contracts: LtHash,
    pub storage: LtHash,
}

pub struct Hub(pub Vec<u64>);

/// Instantiates `Arc<Hub>::drop_slow` here, so later crates import it.
pub fn release(hub: Arc<Hub>) {
    drop(keep(hub));
}

static CONFIG: LazyLock<String> = LazyLock::new(|| std::env::args().next().unwrap_or_default());

/// Forces the lazy static at 0x64f01c0. It is not inlined before link time.
pub fn force_config() {
    LazyLock::force(&CONFIG);
}

#[inline(never)]
#[track_caller]
fn read_json(path: &str) -> anyhow::Result<LtHashes> {
    opaque((path, std::panic::Location::caller()))
}

/// Thin wrapper over the JSON reader, inlined into callers at link time.
#[track_caller]
pub fn read_hashes(path: &String) -> anyhow::Result<LtHashes> {
    read_json(path)
}

/// A second caller keeps the path and location parameters of `read_json` live.
pub fn other_reader() {
    let _ = read_json("");
}
