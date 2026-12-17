fn main() { let p = std::hint::black_box(0usize); if p == 1 { let e: error::NodeError = unsafe { std::mem::zeroed() }; startup::non_validator_gossip_error(e) } }
