// SPDX-License-Identifier: MIT
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Callees of 0x46dbba0 compiled in the same unit in #115 (direct call).
pub mod ext {
    use errm::Error;
    use errm::sm::Ext;
    use std::hint::black_box;
    /// Stand-in for 0x3c06c10 (outcome key check, Err tag 0xfc).
    #[inline(never)]
    pub fn check_outcome(e: &Ext, k: u64) -> Result<(), Error> { if k == black_box(e).a[1] { Ok(()) } else { Err(Error::E252) } }
    /// Outcome key check folded into a Result (inlined).
    pub fn outcome_key(e: &Ext, k: u64) -> Result<u64, Error> { check_outcome(e, k)?; Ok(k) }
}

pub mod exchange {
    pub mod impl_ledger;
}
pub mod spot_meta;

fn main() {
    black_box(exchange::impl_ledger::resolve_token as *const ());
}
