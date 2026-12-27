//! The signed bundles of a block: which ones are let in, and the order of
//! their actions (`RE-009-i3923-bundle-admission`).
use super::*;

/// The reply to each action of a refused bundle (`0x5867678`).
const TAG_BUNDLE_REFUSED: u16 = 0xc6;

/// A signed bundle, with the count of its actions.
#[derive(Clone, Copy, Debug)]
pub(super) struct Bundle {
    pub broadcaster: Address,
    pub nonce: u64,
    pub actions: usize,
}

impl Bundle {
    /// The begin of `0x58679a0`. A refusal by the gate changes nothing. After the gate the
    /// nonce counts as an attempt, and the broadcaster gets a set of nonces, in any case.
    fn admit(&self, clock: BlockClock, state: &mut State<'_>) -> bool {
        // Only a state file says who may send bundles. Without one, each is let in.
        let Some(started) = state.started.as_mut() else { return true };
        // `0x3c3cfc0`. It lets the signer of a validator send some votes too, but
        // `check_started` refuses a block with any of those.
        if !started.broadcasters.contains(&self.broadcaster) {
            return false;
        }
        // `0x560dca0`, on the counters and the sets that the actions use.
        let replay = &mut *state.replay;
        if !replay.rings.contains_key(&self.broadcaster) {
            started.new_rings.push(self.broadcaster);
        }
        replay.counters.attempts = replay.counters.attempts.saturating_add(1);
        let ring = replay.rings.entry(self.broadcaster).or_default();
        let admitted = ring.admit(&self.broadcaster, self.nonce, clock.millis(), None).is_ok();
        if admitted {
            replay.counters.admitted = replay.counters.admitted.saturating_add(1);
        }
        admitted
    }
}

impl Planned {
    /// `0x548c8e0` runs a bundle in four turns: each `noop`, orders that are all
    /// post-only, cancels, and the rest. For the middle two it looks into a `multiSig`.
    pub(super) fn turn(&self) -> u8 {
        let post_only = |row: &[u8; 56]| row[0] == 0 && row[9] == 2;
        match &self.step {
            Step::Noop if self.multi_sig.is_none() => 0,
            Step::Order(batch) if !batch.rows.is_empty() && batch.rows.iter().all(post_only) => 1,
            Step::Modify(request) if request.is_post_only() => 1,
            Step::Cancel(_) => 2,
            _ => 3,
        }
    }
}

/// Run the actions. The results are in the order of the block.
pub(super) fn run(
    bundles: Vec<Bundle>,
    actions: Vec<(Result<Who, u16>, Planned)>,
    clock: BlockClock,
    state: &mut State<'_>,
) -> Result<Vec<ActionResult>, String> {
    let mut results = Vec::with_capacity(actions.len());
    let mut actions = actions.into_iter().enumerate();
    let run = |(index, (who, action)): (usize, (Result<Who, u16>, Planned)), state: &mut State<'_>| {
        action.run(who, clock, state).map(|result| (index, result)).map_err(|reason| format!("action {index}: {reason}"))
    };
    for bundle in bundles {
        let mut rows: Vec<_> = actions.by_ref().take(bundle.actions).collect();
        if !bundle.admit(clock, state) {
            results.extend(rows.iter().map(|_| ActionResult::Rejected(TAG_BUNDLE_REFUSED)));
            continue;
        }
        rows.sort_by_key(|(_, (_, action))| action.turn());
        let mut done = rows.into_iter().map(|row| run(row, state)).collect::<Result<Vec<_>, _>>()?;
        done.sort_by_key(|(index, _)| *index);
        results.extend(done.into_iter().map(|(_, result)| result));
    }
    for row in actions {
        results.push(run(row, state)?.1);
    }
    Ok(results)
}
