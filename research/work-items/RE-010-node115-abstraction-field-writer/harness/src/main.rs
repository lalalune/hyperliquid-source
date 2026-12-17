use node115_alt_trading_action_serialize::payloads::agent_set_abstraction::AgentSetAbstractionAction;
use node115_alt_trading_action_serialize::payloads::user_set_abstraction::UserSetAbstractionAction;
use node115_alt_trading_action_serialize::types::Abstraction;
use serde::Serialize;
use std::hint::black_box;

#[derive(Serialize)]
struct StateA {
    r: u64,
    a: Abstraction,
    s: Vec<u64>,
}

#[inline(never)]
fn named<T: Serialize>(v: &T) -> usize {
    rmp_serde::to_vec_named(v).unwrap().len()
}

fn main() {
    let n = std::env::args().count();
    if n > 7 {
        black_box((
            named::<UserSetAbstractionAction> as fn(&UserSetAbstractionAction) -> usize,
            named::<AgentSetAbstractionAction> as fn(&AgentSetAbstractionAction) -> usize,
            named::<StateA> as fn(&StateA) -> usize,
        ));
    }
}
