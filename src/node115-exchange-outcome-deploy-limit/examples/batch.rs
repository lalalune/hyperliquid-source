//! Question deployment preflight through the call to check_deploy_limits.
#![forbid(unsafe_code)]

#[path = "../src/main.rs"]
mod limits;
use limits::{check_deploy_limits, Address, OutcomeLimits};

/// Semantic projection only. Daily rejection retains the original error.
pub enum BatchError {
    InvalidIndex(u64),
    Static(&'static str),
    BatchTooLarge,
    Daily(limits::ActionError),
}

fn main() {
    use std::hint::black_box;
    black_box(
        check_batch as fn(&Capacity, &OutcomeLimits, &Address, u64, u64, &[Option<Address>]) -> _,
    );
    black_box(limits::record_deploy as fn(&mut OutcomeLimits, &Address, u64));
}

/// Projection of the enclosing state. Offsets are relative to the caller's RSI.
/// Counts at +0x198 and +0x1e0 overlap the opaque head of OutcomeLimits.
pub struct Capacity {
    pub other_slots: u64,      // +0xa0
    pub slots: u64,            // +0xb8
    pub active_outcomes: u64,  // +0x198
    pub active_questions: u64, // +0x1e0
    pub outcomes: u64,         // +0x238
    pub questions: u64,        // +0x240
    pub deployer_limit: u64,   // +0x278
    pub outcome_limit: u64,    // +0x280
    pub question_limit: u64,   // +0x288
}

/// The request supplies a row count (+0x70) and index (+0x78).
/// active_keys projects the optional address at +0x78 of each active 0xa0-byte row.
#[inline(never)]
pub fn check_batch(
    c: &Capacity,
    daily: &OutcomeLimits,
    address: &Address,
    index: u64,
    rows: u64,
    active_keys: &[Option<Address>],
) -> Result<(), BatchError> {
    use BatchError::*;
    if index >= c.slots {
        return Err(InvalidIndex(index));
    }
    let charge = rows.wrapping_add(1);
    if c.outcomes.saturating_add(charge) > 1_000_000 {
        return Err(Static("outcome limit exceeded"));
    }
    if c.outcome_limit.saturating_sub(c.active_outcomes) <= rows {
        return Err(Static("active outcome limit exceeded"));
    }
    if c.questions >= 1_000_000 {
        return Err(Static("question limit exceeded"));
    }
    if c.question_limit <= c.active_questions {
        return Err(Static("active question limit exceeded"));
    }
    let slots = charge.wrapping_mul(2);
    if c.slots.wrapping_add(slots) >= 100_000 || c.other_slots.wrapping_add(slots) >= 100_000 {
        return Err(Static("limit exceeded"));
    }
    if *address != [0; 20] {
        let used = active_keys
            .iter()
            .filter(|key| key.as_ref() == Some(address))
            .count() as u64;
        if c.deployer_limit.saturating_sub(used) <= rows {
            return Err(Static("too many active outcomes for deployer"));
        }
    }
    if rows > 100 {
        return Err(BatchTooLarge);
    }
    check_deploy_limits(daily, address, charge).map_err(BatchError::Daily)
}

#[cfg(test)]
mod tests {
    use super::*;
    use limits::{DeployerRecord, L1Map};

    const USER: Address = [1; 20];

    fn capacity() -> Capacity {
        Capacity {
            other_slots: 1,
            slots: 1,
            active_outcomes: 0,
            active_questions: 0,
            outcomes: 0,
            questions: 0,
            deployer_limit: 101,
            outcome_limit: 101,
            question_limit: 1,
        }
    }

    fn daily() -> OutcomeLimits {
        OutcomeLimits {
            head: [0; 40],
            deployers: L1Map::Small(Default::default()),
            mid: [0; 3],
            deployed_today: 0,
            gap: 0,
            max_per_day: 101,
            max_per_deployer_per_day: 101,
        }
    }

    fn message(result: Result<(), BatchError>) -> &'static str {
        match result {
            Err(BatchError::Static(s)) | Err(BatchError::Daily(limits::ActionError::Static(s))) => {
                s
            }
            _ => panic!("expected static error"),
        }
    }

    #[test]
    fn precedence_and_exact_capacity() {
        let d = daily();
        let mut c = capacity();
        let run = |c: &Capacity| check_batch(c, &d, &USER, 0, 100, &[]);
        c.outcomes = 999_900;
        c.active_outcomes = 1;
        c.questions = 1_000_000;
        c.active_questions = 1;
        assert!(matches!(
            check_batch(&c, &d, &USER, 1, 100, &[]),
            Err(BatchError::InvalidIndex(1))
        ));
        assert_eq!(message(run(&c)), "outcome limit exceeded");
        c.outcomes = 999_899;
        assert_eq!(message(run(&c)), "active outcome limit exceeded");
        c.active_outcomes = 0;
        assert_eq!(message(run(&c)), "question limit exceeded");
        c.questions -= 1;
        assert_eq!(message(run(&c)), "active question limit exceeded");
        c.active_questions = 0;
        c.slots = 99_798;
        assert_eq!(message(run(&c)), "limit exceeded");
        c.slots -= 1;
        c.other_slots = 99_798;
        assert_eq!(message(run(&c)), "limit exceeded");
        c.other_slots -= 1;
        assert!(run(&c).is_ok());
    }

    #[test]
    fn keyed_count_uses_presence_and_all_twenty_bytes() {
        let c = capacity();
        let d = daily();
        let mut other = USER;
        other[19] ^= 1;
        let keys = [None, Some(other), Some(USER), Some(USER)];
        assert!(check_batch(&c, &d, &USER, 0, 99, &keys[..3]).is_ok());
        assert_eq!(
            message(check_batch(&c, &d, &USER, 0, 99, &keys)),
            "too many active outcomes for deployer"
        );
    }

    #[test]
    fn active_before_size_before_daily() {
        let mut c = capacity();
        c.outcome_limit = 102;
        c.deployer_limit = 102;
        let d = daily();
        assert_eq!(
            message(check_batch(&c, &d, &USER, 0, 101, &[Some(USER)])),
            "too many active outcomes for deployer"
        );
        assert!(matches!(
            check_batch(&c, &d, &USER, 0, 101, &[]),
            Err(BatchError::BatchTooLarge)
        ));
        assert!(matches!(
            check_batch(&c, &d, &[0; 20], 0, 101, &[Some([0; 20])]),
            Err(BatchError::BatchTooLarge)
        ));
    }

    #[test]
    fn daily_charge_includes_one_extra_even_for_empty_rows() {
        let mut c = capacity();
        c.deployer_limit = 1;
        let mut d = daily();
        d.deployed_today = 101;
        assert_eq!(
            message(check_batch(&c, &d, &[0; 20], 0, 0, &[Some([0; 20])])),
            "too many outcomes deployed today"
        );
        d.deployed_today = 100;
        d.max_per_deployer_per_day = 0;
        assert!(check_batch(&c, &d, &[0; 20], 0, 0, &[Some([0; 20])]).is_ok());
        assert_eq!(
            message(check_batch(&c, &d, &USER, 0, 0, &[])),
            "too many outcomes deployed today for deployer"
        );
    }

    #[test]
    fn existing_deployer_both_backends() {
        let c = capacity();
        let mut d = daily();
        let entry = || {
            (
                USER,
                DeployerRecord {
                    head: [0; 7],
                    deployed_today: 1,
                    tail: [0; 4],
                },
            )
        };
        for map in [
            L1Map::Small([entry()].into()),
            L1Map::Large([entry()].into()),
        ] {
            d.deployers = map;
            assert!(check_batch(&c, &d, &USER, 0, 99, &[]).is_ok());
            assert_eq!(
                message(check_batch(&c, &d, &USER, 0, 100, &[])),
                "too many outcomes deployed today for deployer"
            );
        }
    }
}
