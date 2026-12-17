use super::{Address, BTreeSet, Moment, tracker::words};
use node115_nonce_key_decode::sequence::pending::main_map::Tracker;

/// Apply the pending pass at 0x3be8660. Supply the keys present in
/// the caller's separate map (exchange +0x968 at 0x2be3ea3).
pub fn consume_pending(tracker: &mut Tracker, now: Moment, preserve_nonces: &BTreeSet<Address>) {
    let cutoff = words(now);
    let linked = &mut tracker.agents.linked;
    let mut due = BTreeSet::new();
    linked.state.pending.retain_mut(|(_, entries)| {
        entries.retain(|&(key, at)| {
            if at > cutoff {
                return true;
            }
            due.insert(key);
            false
        });
        !entries.is_empty()
    });
    for key in due {
        if let Some(i) = linked.agent_to_user.iter().position(|row| row.0 == key) {
            linked.agent_to_user.swap_remove(i);
        }
        if !preserve_nonces.contains(&key) {
            let rows = &mut linked.state.nonces;
            if let Some(i) = rows.iter().position(|row| row.key == key) {
                rows.swap_remove(i);
            }
        }
    }
}

/// After pending cleanup, decide whether to run the owner collection
/// and sweep. On a changed hour return the old exchange +0x4230 value
/// passed to 0x2a8ccc0 and advance the stored counter once.
pub fn advance_sweep(previous: Moment, now: Moment, counter: &mut u64) -> Option<u64> {
    fn delayed_hour(time: Moment) -> u32 {
        let (day, seconds, _) = time.parts();
        // Clamp the shifted clock to 1970-01-01. Leap extensions are
        // confined to second 59, so cannot cross this ten-second cut.
        match seconds.checked_sub(10) {
            _ if day < 719_163 => 0,
            Some(shifted) => shifted / 3600,
            None if day == 719_163 => 0,
            None => 23,
        }
    }

    if delayed_hour(previous) == delayed_hour(now) {
        return None;
    }
    let old = *counter;
    *counter = old.saturating_add(1) % 40;
    Some(old)
}
