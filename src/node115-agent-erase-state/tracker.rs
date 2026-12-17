use super::{Address, BTreeSet, Moment, Vec, remove_named};
use core::num::NonZeroI32;
use node115_daycount_date::node115_date_from_ce_days;
use node115_nonce_key_decode::sequence::pending::main_map::Tracker;

// Decoded maps have unique owners. Keep their wire order on replacement.
fn entry<T: Default>(rows: &mut Vec<(Address, T)>, owner: Address) -> &mut T {
    let index = rows
        .iter()
        .position(|row| row.0 == owner)
        .unwrap_or_else(|| {
            rows.push((owner, T::default()));
            rows.len() - 1
        });
    &mut rows[index].1
}

/// Apply 0x3be79a0 to a successful read_agent_tracker result. The owner
/// lookup at +0x48 creates an empty vector even on a miss. Only a hit
/// reaches the singleton write at +0x120. Retain decoded expiry values.
pub fn erase_decoded(tracker: &mut Tracker, owner: Address, name: &str, now: Moment) -> u16 {
    let rows = entry(&mut tracker.user_to_extra_agents, owner);
    let Some(removed) = remove_named(rows, name, |a| &a.name) else {
        return 0x5c;
    };
    let (day, second, nanos) = now.after_six_seconds().parts();
    let packed = NonZeroI32::new(node115_date_from_ce_days(day) as i32)
        .expect("Moment always carries a representable date");
    let pending = &mut tracker.agents.linked.state.pending;
    *entry(pending, owner) = BTreeSet::from([(removed.agent.address, (packed, second, nanos))]);
    0x1a2
}
