use node115_alt_trading_action_serialize::{
    types::DecimalString, unvalidated::UnvalidatedString, vote_global::PerpCoin,
};
use serde::{__private229::ser::TaggedSerializer, Serialize, Serializer};
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type Named<'a> = TaggedSerializer<
    &'a mut serde_json::Serializer<&'a mut Vec<u8>, serde_json::ser::PrettyFormatter<'a>>,
>;
#[cfg(not(vector))]
type Funding =
    node115_alt_trading_action_serialize::unvalidated::UnvalidatedMap<PerpCoin, DecimalString>;
#[cfg(vector)]
type Funding =
    node115_alt_trading_action_serialize::unvalidated::UnvalidatedVec<(PerpCoin, DecimalString)>;
#[derive(Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum Action {
    #[serde(rename(serialize = "perpDeploy"))]
    Hip3Deploy(Hip3DeployAction),
}
pub enum Hip3DeployAction {
    DisableDex(UnvalidatedString),
    SetFundingMultipliers(Funding),
}
impl Serialize for Hip3DeployAction {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::DisableDex(v) => {
                s.serialize_newtype_variant("Hip3DeployAction", 14, "disableDex", v)
            }
            Self::SetFundingMultipliers(v) => {
                s.serialize_newtype_variant("Hip3DeployAction", 8, "setFundingMultipliers", v)
            }
        }
    }
}
fn main() {
    black_box(Named::serialize_newtype_variant::<UnvalidatedString> as fn(_, _, _, _, _) -> _);
    black_box(Named::serialize_newtype_variant::<Funding> as fn(_, _, _, _, _) -> _);
    black_box(serde_json::to_vec_pretty::<Action> as fn(&Action) -> _);
    black_box(Vec::<u64>::reserve as fn(&mut Vec<u64>, usize));
}
