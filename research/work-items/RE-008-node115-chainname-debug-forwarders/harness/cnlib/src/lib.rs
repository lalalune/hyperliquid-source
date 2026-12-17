//! Chain-name enum in the observed tag order (see src/node115-chain-name-codec). Object-only harness.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChainName { Local, Sandbox, Testnet, Mainnet }
