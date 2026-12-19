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

/// The clock gate at the start of the reassess drivers `0x2bed270` and `0x54c7b10` (the same
/// instructions in both, `0x2bed3a8..0x2bed435` and `0x54c7c4c..0x54c7cce`). `chain` is exchange
/// byte `+0xb9a`; `previous` is the time the caller passes in RSI and `now` exchange `+0x60`.
/// On chain 2 the work runs when the minute of the day differs, in either direction, so a whole
/// number of days apart does not run it; on every other value it runs when the previous date is
/// earlier (packed chrono dates compared signed). The time of day and the nanoseconds of the other
/// chains, and the nanoseconds on chain 2, are not read. begin_block passes the exchange clock from
/// before its update (stack `+0x480`, the same `previous` as [`advance_sweep`]); the action paths
/// pass 1970-01-01 00:00:00 (`0x5ff7b8`). Evidence:
/// `research/work-items/RE-001-i3914-l1-shared-reassess-gate-exec`.
pub fn reassess_due(chain: u8, previous: Moment, now: Moment) -> bool {
    let (previous_day, previous_second, _) = previous.parts();
    let (day, second, _) = now.parts();
    if chain == 2 {
        previous_second / 60 != second / 60
    } else {
        previous_day < day
    }
}
