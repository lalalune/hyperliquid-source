use std::fmt;

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum NodeRole {
    BridgeVoter = 0,
    ReferenceOraclePublisher = 1,
    OutcomeVoter = 2,
    Visor = 3,
}

impl fmt::Display for NodeRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NodeRole::BridgeVoter => f.write_str("bridge-voter"),
            NodeRole::ReferenceOraclePublisher => f.write_str("reference-oracle-publisher"),
            NodeRole::OutcomeVoter => f.write_str("outcome-voter"),
            NodeRole::Visor => f.write_str("visor"),
        }
    }
}
