pub use startup::non_validator_gossip_error;
#[no_mangle] pub extern "C" fn keep(p: *const u8) -> usize { non_validator_gossip_error as usize + p as usize }
