use node115_alt_trading_action_serialize::unvalidated::UnvalidatedCollection;
use serde::Serialize;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Serialize)]
#[serde(tag = "type")]
enum Action {
    PerpDeploy(PerpDeploy),
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
enum PerpDeploy {
    SetSubDeployers {
        sub_deployers: UnvalidatedCollection<Vec<SetSubDeployerInput>>,
    },
}
fn main() {
    black_box(serde_json::to_vec::<Action> as fn(&Action) -> _);
    black_box(rmp_serde::to_vec::<Action> as fn(&Action) -> _);
}

use node115_alt_trading_action_serialize::{
    deploy::hip3_deploy::Hip3SubDeployerActionVariant, vote_global::User,
};
#[repr(C)]
struct SetSubDeployerInput {
    allowed: bool,
    variant: Hip3SubDeployerActionVariant,
    user: User,
}
impl Serialize for SetSubDeployerInput {
    #[inline(always)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut state = s.serialize_struct("SetSubDeployerInput", 3)?;
        state.serialize_field("variant", &self.variant)?;
        state.serialize_field("user", &self.user)?;
        state.serialize_field("allowed", &self.allowed)?;
        state.end()
    }
}
