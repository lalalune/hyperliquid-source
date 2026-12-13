//! #115 listener result at 0x2ad2c13 and 0x2acec3d.
use std::sync::Arc;

use net_utils::{AbciStreamGreeting, gossip::TcpGreeting};

/// The four words passed to the EVM KVS sender. The sender formats the
/// directory string with a suffix. The last word is carried through unchanged.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvmKvsSource {
    pub directory: String,
    pub word: u64,
}

impl EvmKvsSource {
    /// The format template at 0x43aa84 inserts a literal slash. Do not
    /// normalize an empty path or a trailing separator with Path::join.
    pub fn evm_state_path(&self) -> String {
        format!("{}/EvmState", self.directory)
    }
}

/// A populated ClientBlock snapshot at 0x4fbacb3. The cached greeting can
/// be large and is shared across independent connections.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CachedGossipState {
    pub source: EvmKvsSource,
    pub greeting: Arc<AbciStreamGreeting>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct GossipSnapshot {
    pub greeting: Arc<AbciStreamGreeting>,
    pub source: Option<EvmKvsSource>,
}

impl GossipSnapshot {
    /// 0x4fbac40. No cached state is distinct from a present entry with
    /// an empty directory. The latter still schedules an EVM KVS transfer.
    pub fn from_client_block(cache: Option<&CachedGossipState>) -> Self {
        match cache {
            None => Self {
                greeting: Arc::new(AbciStreamGreeting::Kind2),
                source: None,
            },
            Some(entry) => Self {
                greeting: Arc::clone(&entry.greeting),
                source: Some(entry.source.clone()),
            },
        }
    }

    /// The direct ReplicaCmd path at 0x4fc02b3 reads three words starting
    /// at +0x10. The writer at 0x2cd6fa3 emits them in this order.
    pub(super) fn replica_live([field0, field1, field2]: [u64; 3]) -> Self {
        Self {
            greeting: Arc::new(AbciStreamGreeting::Kind1 {
                field0,
                field1,
                field2,
            }),
            source: None,
        }
    }
}

/// Action following a successfully sent greeting. Close has already
/// released the admitted claim. Otherwise the caller still owns the stream.
#[derive(Debug, PartialEq, Eq)]
pub enum GossipNext {
    Stream,
    SendEvmKvs {
        source: EvmKvsSource,
        close_after: bool,
    },
    Close,
}

#[derive(Debug, PartialEq, Eq)]
pub struct GossipSession {
    pub request: TcpGreeting,
    pub next: GossipNext,
}
