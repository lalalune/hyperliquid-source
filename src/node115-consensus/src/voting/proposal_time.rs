//! Proposal batch expiration and unsigned block timestamps.
use super::proposal_order::{ProposalBatch, ProposalOrderKey};
use super::proposal_ring::{ProposalRecord, proposal_iter};
use super::{HotStuffVoteState, ProposalStep};
use crate::round_progression::{
    PACKED_UNIX_EPOCH, PackedDateTime, packed_add_subsecond, packed_day_number,
};
use std::collections::{BTreeSet, VecDeque};

// 0x1567990 clamps only after adding the fractional milliseconds, including
// any leap second. Packed dates fit comfortably in signed milliseconds.
fn unix_millis((date, seconds, nanos): PackedDateTime) -> i64 {
    let days = packed_day_number(date) - packed_day_number(PACKED_UNIX_EPOCH.0);
    let seconds = days * 86_400 + i64::from(seconds);
    (seconds * 1_000 + i64::from(nanos / 1_000_000)).max(0)
}

/// 0x2e14d6d..0x2e14dda compares whole milliseconds but copies all 12 bytes
/// of the winning time. A tie advances the parent, retaining its fraction.
pub(super) fn block_time(clock: PackedDateTime, parent: PackedDateTime) -> PackedDateTime {
    let candidate = packed_add_subsecond(clock, 50_000_000);
    if unix_millis(candidate) > unix_millis(parent) {
        candidate
    } else {
        packed_add_subsecond(parent, 1_000_000)
    }
}

fn eligible(
    state: &HotStuffVoteState,
    excluded: &BTreeSet<[u8; 32]>,
    hash: &[u8; 32],
    key: ProposalOrderKey,
    clock: ProposalOrderKey,
) -> bool {
    !excluded.contains(hash)
        && key.proposal_deadline() >= clock
        && !state.excluded_batches.contains(hash)
}

impl<E> ProposalStep<E> {
    /// Use the packed state clock at +0xb9c. Supply valid candidate timestamps.
    pub fn select_timed_batches(
        &self,
        state: &HotStuffVoteState,
        mut rows: Vec<ProposalBatch>,
        clock: ProposalOrderKey,
        current_round: u64,
        last_proposed_round: &mut u64,
        empty_flag: u8,
    ) -> Option<Vec<[u8; 32]>> {
        let Self::AncestorsReady { excluded } = self else {
            return None;
        };
        rows.retain(|row| eligible(state, excluded, &row.hash, row.key, clock));
        Self::select_survivors(state, rows, current_round, last_proposed_round, empty_flag)
    }

    /// Read the size at backing +0x20 only for survivors (0x2e14a6e).
    /// The resolver receives the opaque backing identity. Selection uses
    /// original timestamps even when deadlines saturate to the same value.
    pub fn select_proposal_ring(
        &self,
        state: &HotStuffVoteState,
        candidates: &VecDeque<ProposalRecord>,
        mut backing_size: impl FnMut(u64) -> u64,
        clock: ProposalOrderKey,
        current_round: u64,
        last_proposed_round: &mut u64,
        empty_flag: u8,
    ) -> Option<Vec<[u8; 32]>> {
        let Self::AncestorsReady { excluded } = self else {
            return None;
        };
        let rows = proposal_iter(candidates)
            .filter_map(|row| {
                let key = ProposalOrderKey(row.date, row.seconds, row.nanos);
                eligible(state, excluded, &row.hash, key, clock).then(|| ProposalBatch {
                    hash: row.hash,
                    key,
                    size: backing_size(row.backing),
                    auxiliary: row.auxiliary,
                })
            })
            .collect();
        Self::select_survivors(state, rows, current_round, last_proposed_round, empty_flag)
    }
}

impl ProposalOrderKey {
    /// Input is the node's valid packed date, second of day and nanoseconds.
    /// The deadline is inclusive. Keep the original key for stable ordering.
    pub fn proposal_deadline(self) -> Self {
        self.after_seconds(10)
    }

    /// Shared by the one-second request retry and ten-second proposal gates.
    pub(super) fn after_seconds(self, delta: u32) -> Self {
        let Self(date, seconds, nanos) = self;
        // Positive whole seconds consume the leap second (0x162aa0c).
        let nanos = if nanos >= 1_000_000_000 {
            nanos - 1_000_000_000
        } else {
            nanos
        };
        let end = seconds + delta;
        if end < 86_400 {
            return Self(date, end, nanos);
        }

        let ordinal = (date >> 4) & 511;
        let days = if date & 8 == 0 { 366 } else { 365 };
        let tomorrow = if ordinal < days {
            date + 16
        } else {
            let year = (date >> 13) + 1;
            if year > 262_142 {
                // Failed checked date addition selects .rodata 0x4679d0.
                return Self(0x7fff_d6de, 86_399, 999_999_999);
            }
            let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
            // Low three bits encode a weekday in 1..=7.
            let weekday = ((date & 7) - 1 + days) % 7 + 1;
            (year << 13) | 16 | if leap { 0 } else { 8 } | weekday
        };
        Self(tomorrow, end - 86_400, nanos)
    }
}

#[cfg(test)]
mod tests {
    use super::ProposalOrderKey as Key;

    #[test]
    fn block_time_compares_clamped_milliseconds_and_keeps_the_fraction() {
        use super::{PACKED_UNIX_EPOCH, block_time};
        use crate::round_progression::PACKED_DATE_TIME_MAX as max;

        let day = PACKED_UNIX_EPOCH.0;
        let at = |nanos| (day, 0, nanos);
        // The candidate is 50.999999 ms. Crossing 50 ms changes the branch
        // even though the parent is still earlier in packed order.
        assert_eq!(block_time(at(999_999), at(49_999_999)), at(50_999_999));
        assert_eq!(block_time(at(999_999), at(50_000_000)), at(51_000_000));
        assert_eq!(block_time(at(0), at(50_000_000)), at(51_000_000));
        assert_eq!(
            block_time(at(0), (day, 86_399, 999_000_001)),
            (day + 16, 0, 1)
        );
        assert_eq!(block_time(at(0), max), max);
        assert_eq!(block_time(max, at(0)), max);

        // Both pre-epoch values clamp to zero even on different days.
        let old = (0xf6_36c9, 0, 123);
        assert_eq!(block_time((0xf6_36d9, 0, 0), old), (old.0, 0, 1_000_123));
        // A leap second extends the parent's Unix count into the next minute.
        let leap = (day, 59, 1_050_000_123);
        assert_eq!(block_time((day, 60, 0), leap), (day, 59, 1_051_000_123));
    }

    #[test]
    fn one_nanosecond_past_deadline_removes_oversized_head() {
        use super::{HotStuffVoteState, ProposalBatch, ProposalStep};
        let ready = ProposalStep::<()>::AncestorsReady {
            excluded: Default::default(),
        };
        let state = HotStuffVoteState::default();
        let rows = [0, 1].map(|i| ProposalBatch {
            hash: [i; 32],
            auxiliary: 0,
            size: if i == 0 { 5_000_001 } else { 1 },
            key: Key(0x201e, 0, i.into()),
        });
        let mut mark = 4;
        assert_eq!(
            ready.select_timed_batches(&state, rows.to_vec(), Key(0x201e, 10, 0), 5, &mut mark, 0),
            None
        );
        assert_eq!(mark, 4);
        assert_eq!(
            ready.select_timed_batches(&state, rows.to_vec(), Key(0x201e, 10, 1), 5, &mut mark, 0),
            Some(vec![[1; 32]])
        );
        assert_eq!(mark, 5);
    }

    #[test]
    fn positive_delta_consumes_leap_second_and_rolls_year_zero() {
        assert_eq!(
            Key((366 << 4) | 4, 86399, 1_999_999_999).proposal_deadline(),
            Key(0x201e, 9, 999_999_999)
        );
        assert_eq!(
            Key(0x7fff_d6de, 86390, 0).proposal_deadline(),
            Key(0x7fff_d6de, 86399, 999_999_999)
        );
    }
}

#[cfg(test)]
#[test]
fn saturated_deadlines_keep_original_order_and_defer_size() {
    let mut queue = VecDeque::new();
    for i in [9u8, 1, 3, 2] {
        queue.push_back(ProposalRecord {
            hash: [i; 32],
            date: 0x7fff_d6de,
            seconds: 86390 + u32::from(i),
            nanos: 0,
            opaque: [0; 60],
            backing: u64::from(i),
            auxiliary: 0,
        });
    }
    let mut state = HotStuffVoteState::default();
    state.excluded_batches.insert([2; 32]);
    let mut mark = 7;
    let clock = ProposalOrderKey(0x7fff_d6de, 86399, 999_999_999);
    let missing = ProposalStep::<()>::RequestAncestor {
        hash: [9; 32],
        argument: 5,
    };
    assert_eq!(
        missing.select_proposal_ring(&state, &queue, |_| unreachable!(), clock, 8, &mut mark, 1),
        None
    );
    assert_eq!(mark, 7);
    let ready = ProposalStep::<()>::AncestorsReady {
        excluded: [[1; 32]].into(),
    };
    let mut reads = Vec::new();
    let selected = ready.select_proposal_ring(
        &state,
        &queue,
        |id| {
            reads.push(id);
            1
        },
        clock,
        8,
        &mut mark,
        0,
    );
    assert_eq!(reads, [9, 3]);
    assert_eq!(selected, Some(vec![[3; 32], [9; 32]]));
    assert_eq!(mark, 8);
}
