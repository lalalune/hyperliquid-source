//! INFERRED #115 RE-012-peer-ingress. Read-only chain release selection.
//! The chain directory is the launcher's choice (visor 0x5b4c40).
//! #115 0x15880c0 reads active and 0x1586340 checks the signed index.
//! No binary is downloaded or selected for execution.
use super::{Chain, NodeError, gossip_error, policy};
use node_runtime::artifact::{IndexedNodeMetadata, NODE_METADATA_FILENAME};
use std::{fs::File, num::NonZeroU64};

const LIMIT: u64 = 64 * 1024;

pub(in crate::observe) struct Release {
    chain: Chain,
    document: IndexedNodeMetadata,
    bytes: Vec<u8>,
}

pub(in crate::observe) fn index(text: &str) -> Result<u64, NodeError> {
    text.parse::<NonZeroU64>()
        .map(NonZeroU64::get)
        .map_err(|_| gossip_error("expected a positive release index"))
}

impl Release {
    pub(in crate::observe) fn load(
        chain: Chain,
        choice: &str,
        remote: bool,
    ) -> Result<Self, NodeError> {
        if !matches!(chain, Chain::Testnet | Chain::Mainnet) {
            return Err(NodeError::Chain);
        }
        let (expected, bytes) = if choice == "active" {
            if !remote {
                return Err(gossip_error(
                    "active release requires public networking, use an index and local node_metadata.json offline",
                ));
            }
            Self::download(chain, |name, limit| policy::download(chain, name, limit))?
        } else {
            let expected = index(choice)?;
            let file = File::open(NODE_METADATA_FILENAME)
                .map_err(|e| gossip_error(format!("{NODE_METADATA_FILENAME}: {e}")))?;
            (expected, policy::bounded(file, LIMIT)?)
        };
        Self::authenticate(chain, expected, bytes)
    }

    fn download(
        chain: Chain,
        mut get: impl FnMut(&str, u64) -> Result<Vec<u8>, NodeError>,
    ) -> Result<(u64, Vec<u8>), NodeError> {
        let dir = chain.as_str();
        let text = get(&format!("{dir}/active"), 64)?;
        let announced = index(std::str::from_utf8(&text).map_err(gossip_error)?.trim())?;
        let metadata = get(
            &format!("{dir}/{announced}/{NODE_METADATA_FILENAME}"),
            LIMIT,
        )?;
        Ok((announced, metadata))
    }

    pub(super) fn authenticate(
        chain: Chain,
        expected: u64,
        bytes: Vec<u8>,
    ) -> Result<Self, NodeError> {
        let document = IndexedNodeMetadata::from_signed_json(
            &bytes,
            chain,
            expected,
            &node115_consensus::verification_primitives().curve,
        )?;
        Ok(Self {
            chain,
            document,
            bytes,
        })
    }

    pub(in crate::observe) fn index(&self) -> u64 {
        self.document.index
    }

    pub(in crate::observe) fn version(&self) -> u64 {
        self.document.metadata.hv
    }

    pub(super) fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub(in crate::observe) fn check(&self, chain: Chain, version: u64) -> Result<(), NodeError> {
        if self.chain != chain {
            return Err(NodeError::Chain);
        }
        node115_abci::state::validate_hardfork_version(version, self.version())
            .map_err(gossip_error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RELEASE: &[u8] = include_bytes!("../../../../../artifacts/node/115/node_metadata.json");

    #[test]
    fn release_directory_index_chain_signatures_and_exact_version() {
        let mut calls = vec![];
        let (i, bytes) = Release::download(Chain::Mainnet, |name, budget| {
            calls.push((name.to_owned(), budget));
            Ok(if calls.len() == 1 {
                b"115\n".to_vec()
            } else {
                RELEASE.to_vec()
            })
        })
        .unwrap();
        assert_eq!(
            calls,
            vec![
                ("Mainnet/active".into(), 64),
                ("Mainnet/115/node_metadata.json".into(), LIMIT)
            ]
        );
        let checked = Release::authenticate(Chain::Mainnet, i, bytes.clone()).unwrap();
        assert_eq!(checked.bytes(), RELEASE);
        assert_eq!(checked.index(), 115);
        checked.check(Chain::Mainnet, 109).unwrap();
        assert!(checked.check(Chain::Mainnet, 110).is_err());
        assert!(checked.check(Chain::Mainnet, 108).is_err());
        assert!(checked.check(Chain::Testnet, 109).is_err());
        assert!(Release::authenticate(Chain::Mainnet, 116, bytes.clone()).is_err());
        assert!(Release::authenticate(Chain::Testnet, 115, bytes.clone()).is_err());
        let altered = String::from_utf8(bytes).unwrap().replace("109,", "110,");
        assert!(Release::authenticate(Chain::Mainnet, 115, altered.into_bytes()).is_err());
        for text in ["0", "-1", "115/hl-node", "18446744073709551616"] {
            assert!(
                Release::download(Chain::Testnet, |name, _| {
                    assert_eq!(name, "Testnet/active");
                    Ok(text.as_bytes().to_vec())
                })
                .is_err()
            );
        }
    }
}
