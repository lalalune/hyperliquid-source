#![recursion_limit = "512"]
#![allow(dead_code)]
include!("body.rs");
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type Pretty<'a, 'b> = serde_json::Serializer<&'a mut Vec<u8>, serde_json::ser::PrettyFormatter<'b>>;
#[no_mangle]
pub fn state(row: &CStaking, s: &mut Pretty<'_, '_>) -> serde_json::Result<()> {
    row.serialize(s)
}

use serde::ser::SerializeStruct;
#[inline(never)]
fn times<S: SerializeStruct>(
    st: &mut S,
    key: &'static str,
    value: &L1Map<CSigner, Time>,
) -> Result<(), S::Error> {
    st.serialize_field(key, value)
}
impl Serialize for CStaking {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("CStaking", 26)?;
        st.serialize_field("stakes", &self.stakes)?;
        st.serialize_field("allowed_validators", &self.allowed_validators)?;
        st.serialize_field("allow_all_validators", &self.allow_all_validators)?;
        st.serialize_field("broadcasters", &self.broadcasters)?;
        st.serialize_field("validator_to_profile", &self.validator_to_profile)?;
        st.serialize_field("delegations", &self.delegations)?;
        st.serialize_field("proposals", &self.proposals)?;
        st.serialize_field("stakes_decay_bucket_guard", &self.stakes_decay_bucket_guard)?;
        st.serialize_field("jailed_signers", &self.jailed_signers)?;
        st.serialize_field("jvt", &self.jvt)?;
        times(&mut st, "jail_until", &self.jail_until)?;
        times(
            &mut st,
            "signer_to_last_manual_unjail_time",
            &self.signer_to_last_manual_unjail_time,
        )?;
        st.serialize_field("retired_signers", &self.retired_signers)?;
        st.serialize_field("native_token_reserve", &self.native_token_reserve)?;
        st.serialize_field("stage_reward_bucket_guard", &self.stage_reward_bucket_guard)?;
        st.serialize_field(
            "validator_to_staged_rewards",
            &self.validator_to_staged_rewards,
        )?;
        st.serialize_field(
            "distribute_reward_bucket_guard",
            &self.distribute_reward_bucket_guard,
        )?;
        st.serialize_field("user_states", &self.user_states)?;
        st.serialize_field("pending_withdrawals", &self.pending_withdrawals)?;
        st.serialize_field(
            "self_delegation_requirement",
            &self.self_delegation_requirement,
        )?;
        st.serialize_field("disabled_validators", &self.disabled_validators)?;
        st.serialize_field("disabled_node_ips", &self.disabled_node_ips)?;
        st.serialize_field("validator_to_state", &self.validator_to_state)?;
        st.serialize_field("lsc", &self.lsc)?;
        st.serialize_field("gms", &self.gms)?;
        st.serialize_field("vms", &self.vms)?;
        SerializeStruct::end(st)
    }
}

type Compound<'a, 'b, 'c> = <&'a mut Pretty<'b, 'c> as Serializer>::SerializeStruct;
#[no_mangle]
pub fn reserve_field(
    st: &mut Compound<'_, '_, '_>,
    key: &'static str,
    v: &Option<Wei>,
) -> serde_json::Result<()> {
    SerializeStruct::serialize_field(st, key, v)
}
