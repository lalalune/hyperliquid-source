//! RE-005 #3912. Owned MessagePack writer for node #115 Action arm 55.
//! The other arms keep the tagged serializer shared. This is a projection,
//! with no claim about the in-memory discriminants of the whole enum.
#![forbid(unsafe_code)]

struct StartFeeTrialAction(node115_alt_trading_action_serialize::payloads::StartFeeTrialAction);
impl Serialize for StartFeeTrialAction {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut st = s.serialize_struct("StartFeeTrialAction", 4)?;
        st.serialize_field("perpAddBaseRate", &self.0.perp_add_base_rate)?;
        st.serialize_field("perpCrossBaseRate", &self.0.perp_cross_base_rate)?;
        st.serialize_field("spotAddBaseRate", &self.0.spot_add_base_rate)?;
        st.serialize_field("spotCrossBaseRate", &self.0.spot_cross_base_rate)?;
        st.end()
    }
}
use node115_alt_trading_action_serialize::payloads::*;
use serde::Serialize;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[allow(dead_code)]
#[derive(Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
enum Action {
    Cancel(CancelAction),
    SendAsset(SendAssetAction),
    VaultTransfer(VaultTransferAction),
    SetReferrer(SetReferrerAction),
    #[serde(rename = "approveAgent")]
    ApproveAgent3(ApproveAgentAction3),
    StartFeeTrial(StartFeeTrialAction),
    ApproveBuilderFee(ApproveBuilderFeeAction),
    ScheduleCancel(ScheduleCancelAction),
    RegisterReferrer(RegisterReferrerAction),
    SetDisplayName(SetDisplayNameAction),
    CreateVault(CreateVaultAction),
    CreateSubAccount(CreateSubAccountAction),
}
fn owned(a: &Action) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    let mut s = rmp_serde::Serializer::new(Vec::new()).with_struct_map();
    a.serialize(&mut s)?;
    Ok(s.into_inner())
}
// Keep the allocation layout parameters live in the shared reserve routine.
fn grow(dest: &mut Vec<u64>, more: &[u64]) {
    dest.extend_from_slice(more)
}
fn main() {
    black_box(grow as fn(&mut _, &_));
    black_box(owned as fn(&_) -> _);
}

#[cfg(test)]
mod tests {
    use super::*;
    use node115_alt_trading_action_serialize::{payloads, types::Text};

    #[test]
    fn named_string_boundaries() {
        for (len, header) in [
            (0, vec![0xa0]),
            (31, vec![0xbf]),
            (32, vec![0xd9, 32]),
            (255, vec![0xd9, 255]),
            (256, vec![0xda, 1, 0]),
            (65535, vec![0xda, 255, 255]),
            (65536, vec![0xdb, 0, 1, 0, 0]),
        ] {
            let rate = "9".repeat(len);
            let payload = || payloads::StartFeeTrialAction {
                perp_add_base_rate: Text(rate.clone()),
                perp_cross_base_rate: Text("0.1".into()),
                spot_add_base_rate: Text("é".into()),
                spot_cross_base_rate: Text("0".into()),
            };
            let mut expected = b"\x85\xa4type\xadstartFeeTrial\xafperpAddBaseRate".to_vec();
            expected.extend(header);
            expected.extend(rate.as_bytes());
            expected.extend(b"\xb1perpCrossBaseRate\xa30.1\xafspotAddBaseRate\xa2\xc3\xa9\xb1spotCrossBaseRate\xa10");
            let action = Action::StartFeeTrial(StartFeeTrialAction(payload()));
            assert_eq!(owned(&action).unwrap(), expected);
            let full = node115_alt_trading_action_serialize::Action::StartFeeTrial(payload());
            assert_eq!(rmp_serde::to_vec_named(&full).unwrap(), expected);
        }
    }
}
