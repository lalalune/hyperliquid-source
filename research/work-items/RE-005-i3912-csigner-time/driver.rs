use node115_alt_trading_action_serialize::{user::Time as Inner, validator::CSigner};
use serde::Serialize;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Serialize)]
#[serde(tag = "type")]
pub enum Action {
    #[serde(rename = "CSignerAction")]
    CSigner(signer::CSignerAction),
}
mod signer {
    use super::*;
    #[cfg(not(single))]
    #[derive(Serialize)]
    pub struct Time(pub Inner);
    #[cfg(single)]
    use super::Inner as Time;
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub enum CSignerAction {
        UnjailSelf,
        JailSelf,
        VoteJail { signer: CSigner, jail_until: Time },
    }
}
fn main() {
    std::hint::black_box(serde_json::to_vec_pretty::<Action> as fn(&Action) -> _);
}
