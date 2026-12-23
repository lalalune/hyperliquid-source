//! node #115 0x1549610: the publisher path of a node role, in base.
use l1_shared::NodeRole;

pub const VALIDATOR_PUBLISHER: &str = "validator-publisher";

#[cfg(not(feature = "inline"))]
fn role_dir(role: NodeRole) -> String {
    match role {
        NodeRole::Visor => "validator-publisher/visor_staging_NOT_READY_FOR_USE".to_string(),
        _ => format!("{}/{}", VALIDATOR_PUBLISHER, role),
    }
}

#[cfg(not(feature = "inline"))]
pub fn publisher_path(role: NodeRole, n: u64) -> String {
    let dir = role_dir(role);
    format!("{}/{}", dir, n)
}

/// Control: the same text with the match written inline. #115 spills n before role; this spills role first.
#[cfg(feature = "inline")]
pub fn publisher_path(role: NodeRole, n: u64) -> String {
    let dir = match role {
        NodeRole::Visor => "validator-publisher/visor_staging_NOT_READY_FOR_USE".to_string(),
        _ => format!("{}/{}", VALIDATOR_PUBLISHER, role),
    };
    format!("{}/{}", dir, n)
}
