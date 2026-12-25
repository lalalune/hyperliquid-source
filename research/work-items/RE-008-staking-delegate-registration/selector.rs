// SPDX-License-Identifier: MIT
//! Caller-side exemption set with the initializer left external.
use p::{Address,staking::Chain};
use std::collections::BTreeMap;
use std::sync::LazyLock;
type Set = BTreeMap<Address, ()>;
unsafe extern "Rust" {
    fn foundation_validators(chain: Chain) -> &'static Set;
    safe fn initial_exempt() -> Set;
}
static EXEMPT_MAINNET: LazyLock<Set> = LazyLock::new(|| initial_exempt());
#[unsafe(no_mangle)]
pub fn exempt(chain: Chain) -> &'static Set {
    match chain {
        Chain::Mainnet => &EXEMPT_MAINNET,
        other => unsafe { foundation_validators(other) },
    }
}
