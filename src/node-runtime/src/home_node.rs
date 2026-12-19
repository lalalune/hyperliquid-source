//! Home node checks from node #115, node/src/node.rs lines 950–991.
use std::{collections::BTreeSet, net::Ipv4Addr, time::Duration};

use dex_registry::format_address_hex;
use net_utils::rw_lock::{ProfiledRwLock, ReadSite};
use node115_base::l1_map::L1Map;

use crate::Chain;

type Address = [u8; 20];

// Chain-specific lookup keys from 0x46f3fc0. The signers themselves
// come from the current state, independently of the gossip artifact.
#[rustfmt::skip]
const SANDBOX: [Address; 4] = [
    [0x7d, 0xb9, 0x97, 0x2a, 0x23, 0x53, 0x70, 0xa3, 0x11, 0xd0, 0xae, 0x3d, 0xfc, 0x54, 0x5a, 0x95, 0x4c, 0x78, 0x65, 0x99],
    [0xa4, 0x0c, 0xf2, 0x73, 0xde, 0x4f, 0x77, 0x27, 0x8b, 0x91, 0x1d, 0xd4, 0xc6, 0xa0, 0x23, 0xd6, 0x06, 0x47, 0xd9, 0x79],
    [0xa8, 0x9a, 0x7f, 0x8a, 0xb7, 0xbc, 0xf9, 0xc5, 0x75, 0x42, 0xe2, 0x2d, 0xc0, 0xe4, 0xb7, 0x68, 0xb0, 0x10, 0x17, 0x62],
    [0xf0, 0x27, 0xb2, 0xab, 0xfa, 0x8d, 0xe8, 0x36, 0xd8, 0xcd, 0xcc, 0xe2, 0x2a, 0xf8, 0x8b, 0xb8, 0xaa, 0xce, 0xf8, 0x49],
];

#[rustfmt::skip]
const TESTNET: [Address; 4] = [
    [0x17, 0x20, 0x54, 0xcf, 0xc0, 0x1b, 0x32, 0xef, 0xfe, 0x0b, 0xf6, 0xaf, 0x7a, 0x15, 0xb3, 0x6e, 0x1a, 0xd7, 0x30, 0xb3],
    [0x3c, 0x83, 0xa5, 0xca, 0xe3, 0x2a, 0x05, 0xe8, 0x8c, 0xa6, 0xa0, 0x35, 0x0e, 0xdb, 0x54, 0x01, 0x94, 0x85, 0x1a, 0x76],
    [0x4d, 0xbf, 0x39, 0x4d, 0xa4, 0xb3, 0x48, 0xb8, 0x8e, 0x80, 0x90, 0xd2, 0x20, 0x51, 0xaf, 0x83, 0xe4, 0xcb, 0xae, 0xf4],
    [0x94, 0x6b, 0xf3, 0x13, 0x5c, 0x7d, 0x15, 0xe4, 0x46, 0x2b, 0x51, 0x0f, 0x74, 0xb6, 0xe3, 0x04, 0xaa, 0xbb, 0x5b, 0x21],
];

#[rustfmt::skip]
const MAINNET: [Address; 4] = [
    [0x5a, 0xc9, 0x9d, 0xf6, 0x45, 0xf3, 0x41, 0x48, 0x76, 0xc8, 0x16, 0xca, 0xa1, 0x8b, 0x2d, 0x23, 0x40, 0x24, 0xb4, 0x87],
    [0x80, 0xf0, 0xcd, 0x23, 0xda, 0x5b, 0xf3, 0xa0, 0x10, 0x11, 0x10, 0xcf, 0xd0, 0xf8, 0x9c, 0x8a, 0x69, 0xa1, 0x38, 0x4d],
    [0xa8, 0x2f, 0xe7, 0x3b, 0xbd, 0x76, 0x8b, 0xc1, 0x5d, 0x1e, 0xf2, 0xf6, 0x14, 0x2a, 0x21, 0xff, 0x8b, 0xd7, 0x62, 0xad],
    [0xdf, 0x35, 0xae, 0xe8, 0xef, 0x56, 0x58, 0x68, 0x61, 0x42, 0xac, 0xd1, 0xe5, 0xab, 0x5d, 0xbc, 0xdf, 0x8c, 0x51, 0xe8],
];

/// The four keys that 0x46f3fc0 selects for `chain`, in ascending byte
/// order, which is the leaf order of the #115 sets. `Local` has no set.
fn chain_keys(chain: Chain) -> [Address; 4] {
    match chain {
        Chain::Local => panic!("invalid chain"),
        Chain::Sandbox => SANDBOX,
        Chain::Testnet => TESTNET,
        Chain::Mainnet => MAINNET,
    }
}

/// Collector 0x3d6dc40, which builds the validator node IPs for the
/// validator arm of the local-state check, for `UseLocal` and for the local
/// restore 0x2cc1120, its only callers. It walks the chain's keys in
/// ascending order and looks each one up once in the profile map. It skips
/// keys without a profile and pushes the IPv4 at value +0x38. `ip` stands
/// for that lookup. `collect` allocates capacity 4 at the first hit and
/// nothing without one, as #115 does.
pub fn validator_node_ips(
    chain: Chain,
    mut ip: impl FnMut(&Address) -> Option<Ipv4Addr>,
) -> Vec<Ipv4Addr> {
    chain_keys(chain).iter().filter_map(|key| ip(key)).collect()
}

/// Projection under the state read lock. Each map entry retains the
/// signer at +0x3c of the value selected by 0x3ced0f0 and 0x3c3f5a0.
pub struct HomeNodeState {
    pub chain: Chain,
    pub signers: L1Map<Address, Address>,
    pub disabled_keys: BTreeSet<Address>,
    pub disabled_ips: BTreeSet<Ipv4Addr>,
}

impl HomeNodeState {
    pub fn new(chain: Chain) -> Self {
        Self {
            chain,
            signers: L1Map::new(),
            disabled_keys: BTreeSet::new(),
            disabled_ips: BTreeSet::new(),
        }
    }

    fn main_keys(&self) -> [Address; 4] {
        chain_keys(self.chain)
    }

    pub(crate) fn main_signers(&self) -> BTreeSet<Address> {
        self.main_keys()
            .iter()
            .filter_map(|k| self.signers.get(k).copied())
            .collect()
    }

    // Both 0x2cbfd74 and 0x4224b4e use 0x64fdb90 for tag 3.
    // The home-node exemption above uses the four-key set at 0x64fdb30.
    pub(crate) fn execution_keys(&self) -> BTreeSet<Address> {
        let mut keys = BTreeSet::from(self.main_keys());
        if self.chain == Chain::Mainnet {
            keys.insert([
                0x66, 0xbe, 0x52, 0xec, 0x79, 0xf8, 0x29, 0xcc, 0x88, 0xe5, 0x77, 0x8a, 0x25, 0x5e,
                0x2c, 0xb9, 0x49, 0x27, 0x98, 0xfd,
            ]);
        }
        keys
    }
}

/// A scheduled node_disabler retains the launch IP and optional identity.
/// The state it checks may change while the worker sleeps.
pub struct HomeNodeCheck<'a> {
    state: &'a ProfiledRwLock<HomeNodeState>,
    ip: Ipv4Addr,
    signer: Option<Address>,
}

impl<'a> HomeNodeCheck<'a> {
    /// 0x5a6cfb0 returns without scheduling a task for a main signer.
    /// A missing IP is fatal only when a worker is required.
    pub fn prepare(
        state: &'a ProfiledRwLock<HomeNodeState>,
        signer: Option<Address>,
        home_ip: Option<Ipv4Addr>,
    ) -> Option<Self> {
        if let Some(address) = signer
            && state.compute_read(ReadSite::Named("is_main_signer"), |s| {
                s.main_signers().contains(&address)
            })
        {
            return None;
        }
        Some(Self {
            state,
            ip: home_ip.expect("Could not get home public ip"),
            signer,
        })
    }

    /// At 0x4faca70 a matching IP takes precedence, even without a signer.
    pub fn check(&self) {
        self.state
            .compute_read(ReadSite::Named("node_disabler"), |state| {
                if state.disabled_ips.contains(&self.ip) {
                    panic!("CONFIGURATION ERROR Home node is disabled: {}", self.ip);
                }
                if let Some(address) = self.signer {
                    for key in &state.disabled_keys {
                        if state.signers.get(key) == Some(&address) {
                            panic!(
                                "CONFIGURATION ERROR Home node is disabled: {}",
                                format_address_hex(&address)
                            );
                        }
                    }
                }
            });
    }

    /// 0x5a6d200 checks before the first sleep and after each completed sleep.
    pub async fn run<F: Future<Output = ()>>(self, mut sleep: impl FnMut(Duration) -> F) -> ! {
        loop {
            self.check();
            sleep(Duration::from_secs(10)).await;
        }
    }
}
