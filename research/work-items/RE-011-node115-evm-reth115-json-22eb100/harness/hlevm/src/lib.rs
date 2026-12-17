//! Model of the first-party EVM block wire wrapper (Reth115 variant). MIT.
use serde::Serialize;

#[derive(Clone, Serialize)]
#[serde(into = "EvmBlock")]
pub struct Reth115Block(pub rethp::Block);

#[derive(Serialize)]
pub enum EvmBlock {
    Reth115(rethp::SealedBlock),
}

impl From<Reth115Block> for EvmBlock {
    fn from(b: Reth115Block) -> Self {
        EvmBlock::Reth115(b.0.seal_slow())
    }
}
