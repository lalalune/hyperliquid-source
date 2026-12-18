use alt_state_decode::exch::*;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn read<T: serde::de::DeserializeOwned>(b: &[u8]) -> Result<T, rmp_serde::decode::Error> {
    rmp_serde::from_slice(b)
}
fn main() {
    use std::hint::black_box;
    type Live = std::collections::btree_set::IntoIter<Outcome>;
    black_box(Live::next as *const ());
    black_box(Live::next_back as *const ());
    black_box(read::<QuestionSpec> as *const ());
    black_box(read::<SettledQuestionSpec> as *const ());
    black_box(read::<OutcomeSpec> as *const ());
    black_box(read::<SettledOutcomeSpec> as *const ());
    black_box(read::<OutcomeSideSpec> as *const ());
    black_box(read::<DeployerState> as *const ());
}
