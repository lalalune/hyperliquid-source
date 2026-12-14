//! Root source selection at #115 0x5644fd0..0x5645ffb. The IPv4 words
//! below are static reconstruction data. Resolution does not contact peers.

use std::net::Ipv4Addr;
use std::path::Path;

use super::{GossipConfigInner, GossipConfigReloader, OVERRIDE_GOSSIP_CONFIG_FILENAME};
use crate::{Chain, NodeError};

/// Only a selected regular file carries a reload timestamp.
#[derive(Clone, Debug)]
pub enum GossipStartup {
    Fixed(GossipConfigInner),
    Override(GossipConfigReloader),
}

impl GossipStartup {
    /// The niche at 0x5644ff1 distinguishes absent roots from a supplied
    /// vector. In particular, an explicit empty vector must fail admission.
    pub fn resolve(
        directory: &Path,
        chain: Chain,
        explicit: Option<Vec<Ipv4Addr>>,
    ) -> Result<Self, NodeError> {
        let roots = if let Some(roots) = explicit {
            roots
        } else if let Some(file) = GossipConfigReloader::from_startup_override(directory, chain)? {
            return Ok(Self::Override(file));
        } else {
            // Signed chain jump entries at 0x9287b4. The stores at 0x5645b34
            // and 0x5645b65 place IPv4 octets in x86 memory order.
            match chain {
                Chain::Local | Chain::Mainnet => {
                    return Err(NodeError::MissingConfigFln(
                        OVERRIDE_GOSSIP_CONFIG_FILENAME.into(),
                    ));
                }
                Chain::Sandbox => vec![Ipv4Addr::from(0x7eeb5f36u32.to_le_bytes())],
                Chain::Testnet => vec![
                    Ipv4Addr::from(0xca85e70du32.to_le_bytes()),
                    Ipv4Addr::from(0xa5a0f936u32.to_le_bytes()),
                ],
            }
        };
        GossipConfigInner::default_for_chain(chain, roots).map(Self::Fixed)
    }

    /// The run entry rejects Local at 0x2aeaf90 before reaching the root
    /// selector. Dry-run file inspection can still call resolve directly.
    pub fn for_non_validator(
        directory: &Path,
        chain: Chain,
        explicit: Option<Vec<Ipv4Addr>>,
    ) -> Self {
        if chain == Chain::Local {
            panic!("unsupported chain");
        }
        match Self::resolve(directory, chain, explicit) {
            Ok(config) => config,
            Err(NodeError::Config(message)) => panic!("{message}"),
            Err(err) => non_validator_gossip_error(err),
        }
    }
}

#[cold]
#[inline(never)]
fn non_validator_gossip_error(err: NodeError) -> ! {
    panic!("error loading gossip config for non-validator: {err}")
}
