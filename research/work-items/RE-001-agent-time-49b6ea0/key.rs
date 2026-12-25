use alt_state_decode::{Address, Time};
use std::collections::BTreeSet;
#[inline(never)]
pub fn remember(set: &mut BTreeSet<(Address, Time)>, key: (Address, Time)) -> bool {
    set.insert(key)
}
