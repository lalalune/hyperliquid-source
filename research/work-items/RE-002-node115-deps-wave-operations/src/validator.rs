//! Validator registration and profile changes.
use crate::types::*;
use serde::Deserialize;
use std::net::Ipv4Addr;

#[derive(Deserialize)]
pub struct CValidator(pub Address);

#[derive(Deserialize)]
pub struct CSigner(pub Address);

#[derive(Deserialize)]
pub enum NodeIp {
    Ip(Ipv4Addr),
}

#[derive(Deserialize)]
pub struct CValidatorProfile {
    pub node_ip: NodeIp,
    pub name: String,
    pub description: String,
    pub delegations_disabled: bool,
    pub commission_bps: u64,
    pub signer: CSigner,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum CValidatorAction {
    Register {
        profile: Unvalidated<CValidatorProfile>,
        unjailed: bool,
        initial_wei: Unvalidated<u64>,
    },
    ChangeProfile {
        node_ip: Option<NodeIp>,
        name: Option<Text>,
        description: Option<Text>,
        unjailed: bool,
        disable_delegations: Option<bool>,
        commission_bps: Option<Unvalidated<u64>>,
        signer: Option<CSigner>,
    },
    Unregister,
}
