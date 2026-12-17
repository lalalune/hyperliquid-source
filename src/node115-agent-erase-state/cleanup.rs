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
