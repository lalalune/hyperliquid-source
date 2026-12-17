//! The time gate between the two proposal hash lookups at 0x2e14826.
use super::proposal_order::{ProposalBatch, ProposalOrderKey};
use super::{HotStuffVoteState, ProposalStep};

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
        rows.retain(|row| {
            !excluded.contains(&row.hash)
                && row.key.proposal_deadline() >= clock
                && !state.excluded_batches.contains(&row.hash)
        });
        Self::select_survivors(state, rows, current_round, last_proposed_round, empty_flag)
    }
}

impl ProposalOrderKey {
    /// Input is the node's valid packed date, second of day and nanoseconds.
    /// The deadline is inclusive. Keep the original key for stable ordering.
    pub fn proposal_deadline(self) -> Self {
        let Self(date, seconds, nanos) = self;
        // Positive whole seconds consume the leap second (0x162aa0c).
        let nanos = if nanos >= 1_000_000_000 {
            nanos - 1_000_000_000
        } else {
            nanos
        };
        let end = seconds + 10;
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
