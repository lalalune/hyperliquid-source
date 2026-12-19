use node115_alt_trading_action_serialize::vote_global::VoteGlobalAction;
#[derive(serde::Serialize)]
#[serde(tag = "type")]
enum Wrap {
    VoteGlobalAction(VoteGlobalAction),
    #[serde(rename = "noop")]
    Noop(node115_alt_trading_action_serialize::user::NoopAction),
}
use serde::Serialize;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    black_box(node115_alt_trading_action_serialize::outcome::root::<Bare> as fn());
    black_box(
        serde_json::ser::Compound::<&mut Vec<u8>, Bare>::ordinary::<u64>
            as fn(&mut _, &'static str, &_) -> _,
    );
    black_box(serde_json::ser::probe_extend::<Bare> as fn(&mut _, &_));
    black_box(words as fn(&mut _, _));
    black_box(write_vote as fn(&_, &mut _) -> _);
}
fn words(v: &mut Vec<u64>, size: usize) {
    v.reserve(size)
}
#[inline(never)]
fn write_vote(
    v: &Wrap,
    s: &mut serde_json::Serializer<&mut Vec<u8>, Bare>,
) -> serde_json::Result<()> {
    v.serialize(s)
}
struct Bare;
impl serde_json::ser::Formatter for Bare {}
