// Adapted from src/node115-alt-trading-action-serialize/src/validator.rs (MIT).
#[cfg(not(shared))]
#[derive(Serialize)]
pub enum ProfileIp {
    Ip(std::net::Ipv4Addr),
}
#[derive(Serialize)]
pub struct CValidatorProfile {
    #[cfg(not(shared))]
    pub node_ip: ProfileIp,
    #[cfg(shared)]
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
