//! Startup signature lists at 0x1506e40 and 0x1507680 and the map check
//! at 0x56471b0 in node #115.

use std::collections::BTreeMap;
use std::sync::Arc;

use net_utils::WireSignature;
use node115_nested_certificate_decision::recover::{Secp256k1, recover_address};

use super::{StateQuorum, StateVote};
use crate::{Chain, GossipArtifacts};

type Address = [u8; 20];

// The 0x14cd400 dispatcher constructs two or four distinct addresses.
// These are independent of the addresses for the second list.
#[rustfmt::skip]
const SANDBOX: [Address; 2] = [
    [0xe5, 0x37, 0x7a, 0x54, 0x0f, 0x41, 0x2e, 0x50, 0xe3, 0x95, 0x33, 0x74, 0xe0, 0x7a, 0xb8, 0x67, 0x71, 0x38, 0x92, 0x4f],
    [0xe8, 0xea, 0x5e, 0xa7, 0x85, 0x61, 0x9f, 0x4d, 0x20, 0xb3, 0x4b, 0x34, 0xca, 0x1d, 0x5c, 0x5f, 0x68, 0xfe, 0x60, 0xa3],
];

#[rustfmt::skip]
const TESTNET: [Address; 2] = [
    [0xc2, 0x5c, 0x4a, 0x1e, 0x38, 0x72, 0xf4, 0xd6, 0x01, 0xd7, 0x0b, 0x5d, 0xb8, 0x56, 0x04, 0xf7, 0x03, 0x9e, 0xce, 0x56],
    [0xe9, 0x2d, 0x5a, 0xfe, 0xda, 0xf9, 0xea, 0xb9, 0x8a, 0x70, 0xb7, 0xb0, 0x11, 0x8b, 0x71, 0x87, 0xc1, 0x29, 0x2c, 0x5c],
];

#[rustfmt::skip]
const MAINNET: [Address; 4] = [
    [0x26, 0x32, 0x94, 0x03, 0x94, 0x13, 0xb9, 0x6d, 0x25, 0xe4, 0x17, 0x3a, 0x5f, 0x75, 0x99, 0xf8, 0xb3, 0x80, 0x15, 0x04],
    [0x58, 0xe1, 0xb0, 0xe6, 0x3c, 0x90, 0x5d, 0x59, 0x82, 0x32, 0x4f, 0xcd, 0x91, 0x08, 0x58, 0x26, 0x23, 0xb8, 0x13, 0x2e],
    [0xda, 0x68, 0x16, 0xdf, 0x55, 0x2c, 0x3f, 0x9e, 0x0f, 0xb6, 0x49, 0x79, 0xfb, 0x35, 0x78, 0x00, 0xd6, 0x90, 0xd7, 0x9b],
    [0xef, 0x23, 0x64, 0xdb, 0x5d, 0xb6, 0xf5, 0x53, 0x9a, 0xa0, 0xbc, 0x11, 0x17, 0x71, 0xa9, 0x4e, 0xe4, 0x76, 0x37, 0xfc],
];

// The two lazy sets built by 0x14c4020 and 0x14c4570.
#[rustfmt::skip]
const OTHER_LISTED: [Address; 5] = [
    [0x25, 0x72, 0xe7, 0x58, 0x76, 0x17, 0x3e, 0x88, 0x92, 0xc7, 0x64, 0x37, 0xab, 0xc0, 0xdb, 0xcc, 0x41, 0xe7, 0x13, 0x97],
    [0x34, 0x7e, 0x6c, 0x73, 0x76, 0xd3, 0x3a, 0x5c, 0x6c, 0x1d, 0x0d, 0xfe, 0x60, 0x6a, 0x49, 0x02, 0xeb, 0x87, 0xcc, 0x86],
    [0x84, 0xee, 0x01, 0xf9, 0xf3, 0x72, 0xd4, 0x52, 0x9c, 0xfe, 0x9e, 0x88, 0x39, 0x41, 0xa8, 0x0a, 0x2c, 0x99, 0xb6, 0xa7],
    [0xb9, 0x31, 0x0f, 0xf6, 0xca, 0xa9, 0x8c, 0xba, 0x94, 0x42, 0xb3, 0x66, 0x38, 0x76, 0xcb, 0xab, 0xab, 0x0b, 0x5a, 0xc6],
    [0xbd, 0xca, 0xe9, 0x9d, 0xbc, 0x8f, 0xf0, 0x81, 0xdd, 0x36, 0xf3, 0x95, 0xb0, 0x56, 0x87, 0xae, 0x71, 0x0b, 0xed, 0x49],
];

// The two lazy sets built by 0x14c4020 and 0x14c4570.
#[rustfmt::skip]
const MAINNET_LISTED: [Address; 2] = [
    [0x5f, 0xd0, 0x3b, 0x40, 0xf2, 0x7b, 0xfb, 0x3b, 0xa5, 0xcd, 0xd1, 0x0b, 0xd7, 0x0f, 0x8d, 0xb3, 0x3a, 0x88, 0xa0, 0x52],
    [0xde, 0x6d, 0x9d, 0xe3, 0xe0, 0x45, 0x44, 0x5d, 0xf6, 0x68, 0x94, 0xa8, 0xef, 0x2b, 0xfd, 0xef, 0x5d, 0x49, 0x7f, 0x08],
];

fn first_list(chain: Chain) -> &'static [Address] {
    match chain {
        Chain::Local => panic!("non-testing local chain"),
        Chain::Sandbox => &SANDBOX,
        Chain::Testnet => &TESTNET,
        Chain::Mainnet => &MAINNET,
    }
}

fn second_list(chain: Chain) -> &'static [Address] {
    match chain {
        Chain::Mainnet => &MAINNET_LISTED,
        _ => &OTHER_LISTED,
    }
}

/// The two checks retain the first failed row and count every failure
/// for one warning after the scan. Duplicates of a listed signer are valid.
#[derive(Debug, PartialEq, Eq)]
pub struct SignatureListResult {
    pub has_quorum: bool,
    pub failed: usize,
    pub first_failed: Option<usize>,
}

/// Local policy read at 0x56472f8 and 0x56473b1. The table maps each
/// eligible key to its expected signer. The fraction is a local setting,
/// independent of the peer's greeting.
#[derive(Clone, Copy, Debug)]
pub struct StateMapPolicy<'a> {
    pub signers: &'a BTreeMap<Address, Address>,
    pub fraction: f64,
}

// Both decoders sort by the 20-byte key and compact equal keys by
// retaining the last row. Iterate in key order for both native layouts.
fn normalized(rows: &[(Address, WireSignature)]) -> BTreeMap<Address, &WireSignature> {
    let mut map = BTreeMap::new();
    for (key, signature) in rows {
        map.insert(*key, signature);
    }
    map
}

// The largest fixed set has five addresses. A bit per listed address
// implements the distinct-key count without retaining peer signatures.
fn check_list<'a>(
    allowed: &[Address],
    signatures: impl IntoIterator<Item = &'a WireSignature>,
    mut recover: impl FnMut(&WireSignature) -> Option<Address>,
    enough: impl FnOnce(usize) -> bool,
) -> SignatureListResult {
    let mut seen = 0u8;
    let mut failed = 0;
    let mut first_failed = None;
    for (row, signature) in signatures.into_iter().enumerate() {
        if let Some(signer) = recover(signature)
            && let Some(index) = allowed.iter().position(|addr| *addr == signer)
        {
            seen |= 1 << index;
        } else {
            first_failed.get_or_insert(row);
            failed += 1;
        }
    }
    SignatureListResult {
        has_quorum: enough(seen.count_ones() as usize),
        failed,
        first_failed,
    }
}

fn check_first<'a>(
    chain: Chain,
    signatures: impl IntoIterator<Item = &'a WireSignature>,
    recover: impl FnMut(&WireSignature) -> Option<Address>,
) -> SignatureListResult {
    let allowed = first_list(chain);
    // 0x1507576..0x1507591. Counts are bounded by four.
    check_list(allowed, signatures, recover, |n| 3 * n > 2 * allowed.len())
}

impl StateQuorum<'_> {
    /// Resolve the current artifact once per map greeting. The two list
    /// gates bypass the artifact read entirely.
    pub fn check_current(
        self,
        artifacts: &GossipArtifacts,
        recover: impl FnMut(&WireSignature) -> Option<Address>,
    ) -> bool {
        if !matches!(self, Self::Maps { .. }) {
            return self
                .check_signatures(artifacts.chain(), recover)
                .is_some_and(|result| result.has_quorum);
        }
        let snapshot = artifacts.snapshot();
        self.check(
            artifacts.chain(),
            StateMapPolicy {
                signers: &snapshot.signers,
                fraction: snapshot.fraction,
            },
            recover,
        )
    }

    /// Check either greeting layout using recovery bound to this vote.
    /// The map path counts matching keys, even if they share a signer.
    ///
    /// # Panics
    /// The first list uses the non-local chain table at 0x14cd400.
    pub fn check(
        self,
        chain: Chain,
        policy: StateMapPolicy<'_>,
        mut recover: impl FnMut(&WireSignature) -> Option<Address>,
    ) -> bool {
        let Self::Maps { left, right } = self else {
            return self
                .check_signatures(chain, recover)
                .is_some_and(|result| result.has_quorum);
        };
        let first = check_first(chain, normalized(left).into_values(), &mut recover);
        if !first.has_quorum {
            return false;
        }

        // 0x561b550 performs the lookup before recovery. Unknown keys
        // never reach the curve. The second scan runs even at fraction 0.
        let mut matched = 0usize;
        for (key, signature) in normalized(right) {
            if let Some(expected) = policy.signers.get(&key)
                && recover(signature).as_ref() == Some(expected)
            {
                matched += 1;
            }
        }
        // Both signed zeroes take the early success at 0x5647435.
        // UCOMISD/JAE rejects ordered >=, accepting unordered results.
        let threshold = policy.fraction * policy.signers.len() as f64;
        policy.fraction == 0.0 || threshold.is_nan() || threshold < matched as f64
    }

    /// Evaluate a list with the caller's recovery routine bound to the vote
    /// message. All entries are visited, including entries after a quorum.
    /// Map evidence needs a separate policy and returns None here.
    ///
    /// # Panics
    /// The first list on the local chain reaches 0x14cdae1 before recovery.
    pub fn check_signatures(
        self,
        chain: Chain,
        recover: impl FnMut(&WireSignature) -> Option<Address>,
    ) -> Option<SignatureListResult> {
        match self {
            Self::Left(rows) => Some(check_first(chain, rows, recover)),
            Self::Right(rows) => {
                // Both builders set +0x18 to one. 0x14c32e2 compares >=.
                Some(check_list(second_list(chain), rows, recover, |n| n >= 1))
            }
            Self::Maps { .. } => None,
        }
    }
}

impl GossipArtifacts {
    /// Admission callback for request_state and restore_state. Resolve the
    /// current policy when the peer's reply arrives, after any intervening
    /// update. The signature lists still use the chain's fixed tables.
    pub fn state_quorum<'a>(
        &'a self,
        curve: &'a impl Secp256k1,
    ) -> impl Fn(&StateVote, StateQuorum<'_>) -> bool + 'a {
        move |vote, evidence| {
            evidence.check_current(self, |sig| {
                recover_address(curve, &sig.to_bytes(), &vote.message).ok()
            })
        }
    }
}

/// Build the startup callback for both lists and maps using local policy.
///
/// # Panics
/// Checking the first list on a local chain panics as in 0x14cd400.
pub fn state_quorum<'a>(
    chain: Chain,
    curve: &'a impl Secp256k1,
    policy: StateMapPolicy<'a>,
) -> impl Fn(&StateVote, StateQuorum<'_>) -> bool + 'a {
    move |vote, evidence| {
        evidence.check(chain, policy, |sig| {
            recover_address(curve, &sig.to_bytes(), &vote.message).ok()
        })
    }
}

/// Build the two ordered list checks for request_state or restore_state.
/// The curve is the verification context from the consensus implementation.
/// Use a separate policy for peers that supply address maps.
///
/// # Panics
/// Checking the first list for a local chain panics as in 0x14cd400.
pub fn state_signature_quorum(
    chain: Chain,
    curve: &impl Secp256k1,
) -> impl Fn(&StateVote, StateQuorum<'_>) -> bool {
    move |vote, evidence| {
        evidence
            .check_signatures(chain, |sig| {
                recover_address(curve, &sig.to_bytes(), &vote.message).ok()
            })
            .is_some_and(|result| result.has_quorum)
    }
}

/// Relative directory inside `STATIC_CONFIG.home_dir` read by `#115 0x5a6d760`
/// (`.rodata 0x43bf07`: `{}/hyperliquid_data/replay_deploy_cold_quorum/{}.json`).
pub const COLD_QUORUM_DIR: &str = "hyperliquid_data/replay_deploy_cold_quorum";

/// Static greeting source label passed from `#115 0x5a6d8dd` (`.rodata 0x93b0f0`, 30 bytes)
/// into `0x5647da0`.
pub const INITIAL_NV_STREAM_GREETING_SRC: &str = "initial_nv_stream_greeting_src";

/// Format the cold quorum JSON path matching `#115 0x5a6d794..0x5a6d7df`
/// (`0x59dbfb0` `String::fmt`, `0x1689420` `u64::fmt`, `.rodata 0x43bf07`).
pub fn cold_quorum_path(home_dir: &str, height: u64) -> String {
    format!("{home_dir}/{COLD_QUORUM_DIR}/{height}.json")
}

/// Heap-allocated `Arc` payload constructed at `#115 0x5a6d901..0x5a6d9f6` (`0xb0` bytes
/// including strong/weak refcounts `1, 1`, prefix words, quorum payload, suffix words, and `height`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ColdQuorumArcPayload<Q, P> {
    pub prefix: P,
    pub quorum: Q,
    pub height: u64,
}

/// Loaded cold quorum greeting bundle returned by `#115 0x5a6d760..0x5a6db2a`
/// (`node/src/node.rs:1012-1013`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadedColdQuorum<H, Q, P> {
    pub header: H,
    pub payload: Arc<ColdQuorumArcPayload<Q, P>>,
}

/// Reconstruct `#115 0x5a6d760..0x5a6db2a` (`node/src/node.rs:1012-1013`):
/// formats [`cold_quorum_path`], unwraps the loader result (panicking on `Err` at
/// `0x5a6da5e..0x5a6daaa`), returns `None` when absent (`0x5a6d88a..0x5a6d892`), and
/// otherwise invokes the greeting-source builder with [`INITIAL_NV_STREAM_GREETING_SRC`]
/// and wraps the resulting payload and `height` in an `Arc`.
///
/// # Panics
/// Panics if `read_quorum` returns `Err`, matching `Result::unwrap()` at `node/src/node.rs:1013:14`.
pub fn load_cold_quorum<Q, E: std::fmt::Debug, H, P>(
    home_dir: &str,
    flag: bool,
    height: u64,
    read_quorum: impl FnOnce(&str) -> Result<Option<Q>, E>,
    build_greeting: impl FnOnce(&Q, bool, &'static str) -> (H, P),
) -> Option<LoadedColdQuorum<H, Q, P>> {
    let path = cold_quorum_path(home_dir, height);
    let quorum = read_quorum(&path).unwrap()?;
    let (header, prefix) = build_greeting(&quorum, flag, INITIAL_NV_STREAM_GREETING_SRC);
    Some(LoadedColdQuorum {
        header,
        payload: Arc::new(ColdQuorumArcPayload {
            prefix,
            quorum,
            height,
        }),
    })
}
