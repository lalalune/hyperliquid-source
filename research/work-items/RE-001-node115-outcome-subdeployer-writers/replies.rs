#![forbid(unsafe_code)]
use serde::Serialize;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub struct User([u8; 20]);
impl Serialize for User {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        impl_serde::serialize::serialize_raw(&mut [0; 42], &self.0, s)
    }
}
type Owned<'a> = &'a mut rmp_serde::Serializer<Vec<u8>>;
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub enum OutcomeTemplateAction {
    RegisterAndAssociateNamedOutcomeFromTemplate,
    RegisterQuestionFromTemplate,
    RegisterStandaloneOutcomeFromTemplate,
    SettleOutcome,
    SettleQuestion,
}
#[derive(Serialize)]
pub struct SubDeployerAllow {
    variant: OutcomeTemplateAction,
    user: User,
    allowed: bool,
}
fn main() {
    use std::hint::black_box as keep;
    keep(rmp_serde::to_vec_named::<SubDeployerAllow> as *const ());
    keep(rmp_serde::to_vec_named::<OutcomeTemplateAction> as *const ());
    keep(SubDeployerAllow::serialize::<Owned> as *const ());
    keep(OutcomeTemplateAction::serialize::<Owned> as *const ());
}
