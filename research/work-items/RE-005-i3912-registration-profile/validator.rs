//! Validator registration and profile changes.
use crate::types::Address;
use crate::unvalidated::{Unvalidated, UnvalidatedString};
use serde::Serialize;
use std::net::Ipv4Addr;

#[derive(Serialize)]
pub struct CValidator(pub Address);

#[derive(Serialize)]
#[serde(transparent)]
pub struct CSigner(pub Address);

pub enum NodeIp {
    Ip(Ipv4Addr),
}

#[derive(Serialize)]
pub struct CValidatorProfile {
    pub node_ip: NodeIp,
    pub name: String,
    pub description: String,
    pub delegations_disabled: bool,
    pub commission_bps: u64,
    pub signer: CSigner,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub enum CValidatorAction {
    Register {
        profile: Unvalidated<CValidatorProfile>,
        unjailed: bool,
        initial_wei: Unvalidated<u64>,
    },
    ChangeProfile {
        node_ip: Option<NodeIp>,
        name: Option<UnvalidatedString>,
        description: Option<UnvalidatedString>,
        unjailed: bool,
        disable_delegations: Option<bool>,
        commission_bps: Option<Unvalidated<u64>>,
        signer: Option<CSigner>,
    },
    Unregister,
}

impl Serialize for NodeIp {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Ip(ip) => s.serialize_newtype_variant("NodeIp", 0, "Ip", ip),
        }
    }
}
