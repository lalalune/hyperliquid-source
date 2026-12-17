//! Six-variant consensus enum in the observed tag order (names from the #115 Debug name table).
//! The real type name is unknown; ConsensusStage is a placeholder. Object-only harness.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConsensusStage { CertifiedTwoChain, CommitTx, CommitBlock, VoteTx, VoteBlock, Propose }
