//! Validator registration and profile changes.
use crate::types::Address;
use crate::unvalidated::{Unvalidated, UnvalidatedString};
use serde::Serialize;
use std::net::Ipv4Addr;

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct CValidator(pub Address);

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct CSigner(pub Address);

#[derive(Serialize, Clone, Debug, PartialEq)]
pub enum NodeIp {
    Ip(Ipv4Addr),
}

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct CValidatorProfile {
    pub node_ip: NodeIp,
    pub name: UnvalidatedString,
    pub description: UnvalidatedString,
    pub delegations_disabled: bool,
    pub commission_bps: u64,
    pub signer: CSigner,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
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
