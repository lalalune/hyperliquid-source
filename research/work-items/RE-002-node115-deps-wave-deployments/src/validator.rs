//! Validator registration and profile changes.
use crate::types::*;
use serde::Deserialize;
use std::net::Ipv4Addr;

#[derive(Deserialize)]
pub struct CValidator(pub Address);

#[derive(Deserialize)]
pub struct Time(pub chrono::NaiveDateTime);

#[derive(Deserialize)]
pub struct CSigner(pub Address);

#[derive(Deserialize)]
pub enum NodeIp {
    Ip(Ipv4Addr),
}

#[derive(Deserialize)]
pub struct CValidatorProfile {
    pub node_ip: NodeIp,
    pub name: Text,
    pub description: Text,
    pub delegations_disabled: bool,
    pub commission_bps: u64,
    pub signer: CSigner,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub enum CValidatorAction {
    Register {
        profile: Unvalidated<CValidatorProfile>,
        #[serde(default)]
        unjailed: bool,
        initial_wei: InitialWei,
    },
    ChangeProfile {
        node_ip: Option<NodeIp>,
        name: Option<Text>,
        description: Option<Text>,
        #[serde(default)]
        unjailed: bool,
        disable_delegations: Option<bool>,
        commission_bps: Option<Units>,
        signer: Option<CSigner>,
    },
    Unregister,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub enum CSignerAction {
    UnjailSelf,
    JailSelf,
    #[serde(rename_all = "snake_case")]
    VoteJail { signer: CSigner, jail_until: Time },
}
