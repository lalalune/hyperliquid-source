//! What node #115's consensus event loop `0x2af77f0` does around the event handler `0x2e098e0`
//! (RE-008-node115-consensus-event-loop).
//!
//! The loop waits on nine things at once (`0x2cdca20`): five receivers, the two timers of the
//! consensus state and two periodic ones. After each event it drops the messages that this node
//! may not send ([`Outgoing`]) and passes the rest on in order.
//!
//! The receivers, the observers of the state and the status ticker (60 s) are outside this module.

use crate::block_rules::{BlockJustification, ConsensusBlock};
use crate::nested_certificate::Certificate;
use crate::round_progression::Address;
use crate::state_queries::is_validator;
use crate::voting::VoteMembership;

/// The period of the vote timer in seconds, `0x2af7add`. The bits are one below those of `0.1`.
pub const VOTE_TICK_SECONDS: f64 = f64::from_bits(0x3fb9_9999_9999_9999);
/// The period of event 5 in seconds, `0x2af7a71`: the check of the validators' heartbeats.
pub const HEARTBEAT_TICK_SECONDS: f64 = 10.0;

/// One arm of the selector that ends without a message, with its index in the handler's table.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LoopTimer {
    /// 2: the round's timeout.
    Primary = 2,
    /// 3: this node leads and may propose an empty block.
    Leader = 3,
    /// 4: vote, if the earliest vote time has come. Nothing else wakes the loop for it.
    Vote = 4,
    /// 5.
    Heartbeat = 5,
}

/// `0x2cf08b0`: the next period begins when the loop waits again, not when the last one ended.
#[derive(Clone, Debug)]
struct Ticker {
    period: u64,
    due: Option<u64>,
}

impl Ticker {
    fn new(seconds: f64) -> Self {
        Self {
            period: (seconds * 1e9).round() as u64,
            due: None,
        }
    }

    fn poll(&mut self, now: u64) -> bool {
        let period = self.period;
        let ready = now >= *self.due.get_or_insert_with(|| now.saturating_add(period));
        if ready {
            self.due = None;
        }
        ready
    }
}

/// The four timers on a clock in nanoseconds.
#[derive(Clone, Debug)]
pub struct LoopTimers {
    primary: Option<u64>,
    leader: Option<u64>,
    vote: Ticker,
    heartbeat: Ticker,
}

impl Default for LoopTimers {
    fn default() -> Self {
        Self {
            primary: None,
            leader: None,
            vote: Ticker::new(VOTE_TICK_SECONDS),
            heartbeat: Ticker::new(HEARTBEAT_TICK_SECONDS),
        }
    }
}

impl LoopTimers {
    /// The loop does this at its start (`0x2af799d`), the handler when the round changes.
    pub fn set_primary(&mut self, due: u64) {
        self.primary = Some(due);
    }

    /// At the start only if this node proposes the first round (`0x2af79ad`).
    pub fn set_leader(&mut self, due: u64) {
        self.leader = Some(due);
    }

    /// Wait at `now`: a timer that has ended, or `None`. A timer of the state fires once.
    ///
    /// The target begins with a random arm. This takes them in the order of the selector's table.
    pub fn poll(&mut self, now: u64) -> Option<LoopTimer> {
        // An arm that is ready ends the wait. The periods of the arms after it have not begun.
        if self.primary.take_if(|due| *due <= now).is_some() {
            return Some(LoopTimer::Primary);
        }
        if self.leader.take_if(|due| *due <= now).is_some() {
            return Some(LoopTimer::Leader);
        }
        if self.vote.poll(now) {
            return Some(LoopTimer::Vote);
        }
        self.heartbeat.poll(now).then_some(LoopTimer::Heartbeat)
    }

    /// When to wait again if nothing else happens.
    pub fn next_due(&self) -> Option<u64> {
        [self.primary, self.leader, self.vote.due, self.heartbeat.due]
            .into_iter()
            .flatten()
            .min()
    }
}

/// A message in the handler's result, as far as the filter `0x2317b10` reads it.
#[derive(Clone, Copy, Debug)]
pub enum Outgoing<'a> {
    Block(&'a ConsensusBlock),
    /// Its validator-set round (message `+0x48`).
    Vote(u64),
    /// Timeout or timeout certificate: its high QC.
    HighQc(&'a Certificate),
    /// Committed blocks and block requests, tags 0 and 7.
    Unchecked,
}

impl Outgoing<'_> {
    /// The round at which this node must have stake to send the message.
    pub fn stake_round(&self) -> Option<u64> {
        match self {
            Self::Block(block) => Some(match &block.justification {
                BlockJustification::Qc(qc) => qc.f40,
                BlockJustification::Tc { tc, extra_qc } => {
                    extra_qc.as_ref().unwrap_or(&tc.high_qc).f40
                }
            }),
            Self::Vote(round) => Some(*round),
            Self::HighQc(qc) => Some(qc.f40),
            Self::Unchecked => None,
        }
    }

    /// Whether the message leaves the loop. A stake lookup that fails counts as no stake.
    pub fn is_sent(&self, stakes: &impl VoteMembership, me: &Address) -> bool {
        self.stake_round()
            .is_none_or(|round| is_validator(stakes, round, me))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCHEDULE: &str = include_str!(
        "../../../research/work-items/RE-008-node115-consensus-event-loop/schedule.tsv"
    );
    const MILLI: u64 = 1_000_000;

    /// `(ms, event)` of one run of the target, with the folded ticks written out.
    fn events(run: &str) -> Vec<(u64, u64)> {
        let mut out = Vec::new();
        for line in SCHEDULE.lines() {
            let row: Vec<&str> = line.split('\t').collect();
            if row[0] != run || row[2] != "event" {
                continue;
            }
            let (from, event) = (row[1].parse().unwrap(), row[3].parse().unwrap());
            out.push((from, event));
            if let Some(rest) = row[4].strip_prefix("to ") {
                let (to, step) = rest.split_once(", every ").unwrap();
                let (to, step): (u64, u64) = (
                    to.parse().unwrap(),
                    step.trim_end_matches(" ms").parse().unwrap(),
                );
                out.extend((1..=(to - from) / step).map(|i| (from + i * step, event)));
            }
        }
        out
    }

    /// The loop alone: every event takes `cost`.
    fn run(leads: bool, cost: u64, end: u64) -> Vec<(u64, u64)> {
        let (mut timers, mut now, mut out) = (LoopTimers::default(), 0, Vec::new());
        timers.set_primary(3_900 * MILLI);
        if leads {
            timers.set_leader(1_100 * MILLI);
        }
        while now <= end * MILLI {
            match timers.poll(now) {
                Some(timer) => {
                    out.push((now / MILLI, timer as u64));
                    now += cost * MILLI;
                }
                None => now = timers.next_due().unwrap(),
            }
        }
        out
    }

    #[test]
    fn timers_follow_the_target() {
        // The target's order at one instant depends on its random first arm.
        let sorted = |mut rows: Vec<(u64, u64)>| {
            rows.sort_unstable();
            rows
        };
        let idle = events("idle");
        assert_eq!(idle.len(), 201 + 4);
        assert_eq!(sorted(run(true, 0, 20_100)), sorted(idle));
        assert_eq!(run(false, 30, 1_000), events("busy"));
    }
}
