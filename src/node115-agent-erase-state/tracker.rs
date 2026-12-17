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
    schedule(tracker, owner, removed.agent.address, now);
    0x1a2
}

fn schedule(tracker: &mut Tracker, owner: Address, displaced: Address, now: Moment) {
    let (day, second, nanos) = now.after_six_seconds().parts();
    let packed = NonZeroI32::new(node115_date_from_ce_days(day) as i32)
        .expect("Moment always carries a representable date");
    let pending = &mut tracker.agents.linked.state.pending;
    *entry(pending, owner) = BTreeSet::from([(displaced, (packed, second, nanos))]);
}

use node115_nonce_key_decode::sequence::pending::main_agent::MainAgent;

fn blocked(tracker: &Tracker, owner: Address) -> bool {
    tracker
        .agents
        .linked
        .state
        .pending
        .iter()
        .any(|row| row.0 == owner)
}

/// Named zero-key path from the pending-owner check at 0x2c75ac7.
/// The caller has already resolved the name and validated the deadline.
pub fn clear_named(tracker: &mut Tracker, owner: Address, name: &str, now: Moment) -> u16 {
    if blocked(tracker, owner) {
        return 0x173;
    }
    erase_decoded(tracker, owner, name, now)
}

/// Primary path from the same check. Accept a validated expiry and key.
/// Zero clears the primary. Displaced reverse bindings survive until cleanup.
pub fn write_primary(tracker: &mut Tracker, owner: Address, next: MainAgent, now: Moment) -> u16 {
    if blocked(tracker, owner) {
        return 0x173;
    }
    let primary = &mut tracker.agents.user_to_main_agent;
    let current = primary.iter().position(|row| row.0 == owner);
    let reverse = &mut tracker.agents.linked.agent_to_user;
    let key = next.address;
    let displaced = if key == [0; 20] {
        current.map(|i| primary.swap_remove(i).1)
    } else if let Some((_, user)) = reverse.iter().find(|row| row.0 == key) {
        let Some(i) = current else { return 0x54 };
        if *user != owner || primary[i].1.address != key {
            return 0x54;
        }
        primary[i].1 = next;
        None
    } else {
        reverse.push((key, owner));
        match current {
            Some(i) => Some(core::mem::replace(&mut primary[i].1, next)),
            None => {
                primary.push((owner, next));
                None
            }
        }
    };
    if let Some(old) = displaced {
        schedule(tracker, owner, old.address, now);
    }
    0x1a2
}
