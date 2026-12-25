//! The hardfork of a state: which one, and where it began. A freeze ends a
//! hardfork, and the next start of a node begins the one after it.
//!
//! #115 does that when it loads a state whose scheduled freeze height is its own
//! height (`0x2adce40`, `0x2cc1120`). Then it compares the version with that of the
//! release and panics if they differ (`0x595aff0`, `node/src/startup.rs:60:21`), so
//! the release from before the freeze does not go on. Both run modes do both:
//! `RE-012-i3927-hardfork-version-check`.
//!
//! The version of the release comes from the signed `node_metadata.json`, as in #115,
//! if the data directory has that file. #115 cannot start without it. A local chain
//! here can: it has [`BINARY_HARDFORK_VERSION`].

use std::fmt;
use std::io;
use std::path::Path;

use global_constants::ChainName;

use node115_abci::state::validate_startup_hardfork;
use node115_base::limited_display::LimitedDisplay;

use crate::engine::{BINARY_HARDFORK_VERSION, NodeEngine};
use crate::ledgers::{put, take};
use crate::loopback_sync::ingress::signed_version;
use crate::wallet::program_label;

/// The version of a chain that has not been through a freeze.
pub const GENESIS_HARDFORK_VERSION: u64 = 1;

/// Part of the state root. The round is the anchor of the epochs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct HardforkStart {
    /// Freezes that the chain has been through.
    pub freezes: u64,
    /// `initial_height`, context `+0x10`.
    pub height: u64,
}

impl HardforkStart {
    /// Context `+0x18`.
    pub fn version(&self) -> u64 {
        GENESIS_HARDFORK_VERSION.saturating_add(self.freezes)
    }

    /// `height` is that of the frozen state (`0x2addb7e..0x2addb9c`).
    pub fn next(self, height: u64) -> Self {
        Self { freezes: self.freezes.saturating_add(1), height }
    }

    /// All zero bytes for the default.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        put(&mut out, (self.freezes, self.height));
        out
    }

    pub fn decode(input: &mut &[u8]) -> Result<Self, String> {
        let (freezes, height) = take(input)?;
        Ok(Self { freezes, height })
    }
}

/// The line on standard output with the template `0x440428` (`0x2addb55`).
fn frozen_warning(time: impl fmt::Display, program: &str, height: u64) -> String {
    let text = LimitedDisplay("applying hardfork to frozen local abci_state");
    format!("{time} WARN >>> {program} @@ {text} @@ [abci_state.height(): {}]\n\n", LimitedDisplay(height))
}

/// The step from a frozen state to the next hardfork.
///
/// # Panics
/// With the text of #115 if the state is past its freeze height.
pub fn begin_after_freeze(engine: &mut NodeEngine) {
    let height = engine.latest_height();
    match engine.freeze_height() {
        Some(freeze) if freeze < height => {
            panic!("assertion failed: freeze_height >= self.locus.context.height()")
        }
        Some(freeze) if freeze == height => {
            let time = chrono::Utc::now().naive_utc().format("%Y-%m-%dT%H:%M:%S%.3fZ");
            print!("{}", frozen_warning(time, program_label(), height));
            engine.begin_hardfork();
        }
        _ => {}
    }
}

/// The version that this program can run on `chain`.
///
/// # Errors
/// If `node_metadata.json` is there and cannot be read, is not signed for `chain`,
/// or belongs to another release than #115.
pub fn binary_version(chain: ChainName, data_dir: &Path) -> io::Result<u64> {
    // The tests of the next release run this one with another version. Only the
    // non-default feature reads it.
    #[cfg(feature = "fault-injection")]
    if let Ok(text) = std::env::var("HL_NODE_HARDFORK_VERSION") {
        return Ok(text.parse().expect("HL_NODE_HARDFORK_VERSION is a number"));
    }
    let signed = signed_version(chain.into(), data_dir)?;
    Ok(signed.unwrap_or(BINARY_HARDFORK_VERSION))
}

/// The last check of the startup future.
///
/// # Panics
/// With the text of #115 if there is no version of the release, or if the state has
/// any other one.
pub fn check_version(engine: &NodeEngine, binary: io::Result<u64>) {
    let checked = validate_startup_hardfork(engine.hardfork_version(), 0, || binary, |&binary, _, _| Ok(binary));
    if let Err(error) = checked {
        // The template of the text belongs to the outer value, which is cut as a whole.
        panic!("{}", LimitedDisplay(error));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_warning_has_the_height() {
        assert_eq!(
            frozen_warning("T", "hl-node", 7),
            "T WARN >>> hl-node @@ applying hardfork to frozen local abci_state @@ [abci_state.height(): 7]\n\n"
        );
    }

    #[test]
    fn versions_stop_at_the_largest() {
        let last = HardforkStart { freezes: u64::MAX - 1, height: 3 };
        assert_eq!((last.version(), last.next(9).version(), last.next(9).next(9).height), (u64::MAX, u64::MAX, 9));
        assert_eq!(HardforkStart::default().encode(), [0, 0]);
    }
}
