//! The compared function: a profiled read of the watched validator configuration.
use crate::file_mod_time_tracker::FileModTimeTracker;
use crate::profiled::Profiled;
use base::CodeLocation;
use std::hint::black_box;
use wallet::{H256, Wallet, wallet_from_key};

/// 0x50 bytes; only the key at +0x18 is read.
#[repr(C)]
pub struct ValidatorConfig {
    head: [u64; 3],
    key: H256,
    tail: [u64; 3],
}
type Watched = Profiled<FileModTimeTracker<ValidatorConfig>>;

/// 0x2a45950.
#[inline(never)]
fn read_wallet(config: &Watched, site: CodeLocation) -> Wallet {
    config.compute_read(
        |c| {
            let key = c.get().key;
            wallet_from_key(&key).expect("invalid validator wallet")
        },
        site,
    )
}

/// Lock scope with the two calls of 0x29c61c0; its own body is not compared.
#[inline(never)]
pub fn validator_wallet(id: &(u64, bool), config: &Watched, site: &CodeLocation) -> Wallet {
    if !id.1 {
        return read_wallet(config, *site);
    }
    let held = black_box(id.0);
    let r = read_wallet(config, *site);
    black_box(held);
    r
}
