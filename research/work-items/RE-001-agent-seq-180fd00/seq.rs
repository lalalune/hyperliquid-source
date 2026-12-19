use alt_state_decode::{agents, exch, trackers::NonceSet, Address, Time, User};
use rmp_serde::decode::Error;
use serde::Deserialize as De;
#[derive(De)]
pub struct AgentTracker {
    pub user_to_main_agent: exch::SeqMap<User, agents::MainAgent>,
    #[serde(default)]
    pub user_to_extra_agents: exch::SeqMap<User, Extras>,
    pub agent_to_user: exch::SeqMap<Address, User>,
    #[serde(default)]
    pub address_to_nonce_set: exch::SeqMap<Address, NonceSet>,
    #[serde(default)]
    pub user_to_pending_agent_removals: exch::SeqMap<User, (Address, Time)>,
}
#[inline(never)]
pub fn read(bytes: &[u8]) -> Result<AgentTracker, Error> {
    rmp_serde::from_slice(bytes)
}
#[derive(De)]
#[serde(transparent)]
pub struct Extras(pub Vec<agents::ExtraAgent>);

#[inline(never)]
pub fn skip(bytes: &[u8]) -> Result<serde::de::IgnoredAny, Error> {
    let mut decoder = rmp_serde::Deserializer::from_read_ref(bytes);
    serde::Deserializer::deserialize_seq(&mut decoder, serde::de::IgnoredAny)
}
