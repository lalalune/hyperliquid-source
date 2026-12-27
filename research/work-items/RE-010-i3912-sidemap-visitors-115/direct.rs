use node115_alt_trading_action_deserialize::outcome::UnvalidatedTemplateRole;
use std::hint::black_box;

fn read(input: &[u8]) -> Result<UnvalidatedTemplateRole, rmp_serde::decode::Error> {
    rmp_serde::from_slice(input)
}
fn main() {
    black_box(read as fn(_) -> _);
}
