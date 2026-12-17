#![forbid(unsafe_code)]
#![allow(dead_code)]

use std::net::Ipv4Addr;

#[repr(u16)]
pub enum StakingErr {
    Placeholder0 = 0,
    InvalidNodeIp = 0x12f,
    InvalidName = 0x130,
    InvalidDescription = 0x131,
    InvalidCommission = 0x132,
    WidePayload([u64; 14]) = 0x1a1,
}

#[repr(C)]
pub struct ValidatorProfile {
    pub name: String,
    pub description: String,
    pub commission_bps: u64,
    pub node_ip: Ipv4Addr,
    pub rest: [u32; 7],
}

#[inline(never)]
pub fn validator_profile_validate(
    profile: ValidatorProfile,
    allow_private_ip: bool,
    prev_commission_bps: Option<u64>,
) -> Result<ValidatorProfile, StakingErr> {
    match (base_stub::is_global_ipv4(profile.node_ip), allow_private_ip) {
        (false, false) => return Err(StakingErr::InvalidNodeIp),
        _ => {}
    }
    if profile.name.len() > 50 || profile.name.is_empty() {
        return Err(StakingErr::InvalidName);
    }
    if profile.description.is_empty() || profile.description.len() > 1000 {
        return Err(StakingErr::InvalidDescription);
    }
    if profile.commission_bps > 10_000 {
        return Err(StakingErr::InvalidCommission);
    }
    let max_prev = prev_commission_bps.unwrap_or(10_000);
    if profile.commission_bps > max_prev && profile.commission_bps > 100 {
        return Err(StakingErr::InvalidCommission);
    }
    Ok(profile)
}
