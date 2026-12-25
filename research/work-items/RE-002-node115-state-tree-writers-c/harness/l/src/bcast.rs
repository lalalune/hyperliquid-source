//! Who sent a delayed action.
use super::*;
#[derive(Ser)] pub enum DelayedActionBroadcaster { Evm(spot::FixedBytes<32>), Broadcaster(User) }
