//! Independently authored `#![forbid(unsafe_code)]` Rust reconstruction of node
//! #115's consensus expensive-status and validator-connectivity monitor in
//! `node/src/consensus/state.rs` (`0x2e11b00..0x2e13c3a`, 8,506 B, 1,652 insns).
//!
//! Target binary: Linux x86-64 node #115 (`artifacts/node/115/hl-node`), SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
//!
//! Direct binary anchors verified in
//! `research/work-items/RE-008-i3926-state-2e11b00-emulation-115/`:
//! - Entry (`0x2e11b00`): captures monotonic start `Instant` (`0x5c842e0(1)`),
//!   queries jailed validators (`0x64e8738` -> `0x595c3a0`, swallowing `Err` as
//!   `None`), then queries the active validator set (`0x64e8708` -> `0x595c270`,
//!   propagating `Err` immediately to `sret` at `0x2e12be4`).
//! - Pair connectivity scan (`0x2e11cae..0x2e12c4a`): iterates `(dest, source)`
//!   across active validators; records missing `dest` entries in
//!   `validators_missing_heartbeat`; mutates `peer_last_rounds[dest]` via
//!   `entry(source).or_default()` (`0x2dbab40` + `0x2421f40`); classifies pairs
//!   with `round.checked_sub(last_round) >= Some(30_000)` (`0x7530` at
//!   `0x2e1246f`) where neither `source` nor `dest` is jailed; tracks
//!   `disconnected_validators`, `affected_validators`, and pairs touching
//!   `home_validator` (`state+0xbc0`).
//! - Non-local chain guards (`0x2e12c4b`, `0x2e12fc1`): forces `STATIC_CONFIG`
//!   (`0x64e0918` / `0x64df9f0`) and panics `unimplemented!()`
//!   (`aws_name.rs:213:29`) if `chain_byte` (`state+0xbd5`) is `0` (`Local`)
//!   whenever `disconnected_validators` or the low-heartbeat filter (`0x4d55cc0`)
//!   is non-empty.
//! - Alert logging (`0x2e12c76..0x2e12d6d`): emits `state.rs:495:13`
//!   (`0x64e0b18`) when `home_disconnected_validators` is non-empty.
//! - Next-proposers schedule (`0x2e12d6d..0x2e12f1e`): queries `0x64e86f0`
//!   (`0x595cb30`) for 20 (`0x14`) saturating rounds starting at `self.round`
//!   with `schedule_round` (`state+0x760`), mapping `Err` to `None`.
//! - Horizon & final-until (`0x2e1300b..0x2e130c4`, `0x2e132bd`):
//!   `final_until = max(validator_set_round.saturating_add(2000), execution_round.saturating_add(200).saturating_add(1))`,
//!   `horizon_margin = min(final_until, i64::MAX) - min(schedule_round, i64::MAX)`.
//! - Stakes, wall-clock heartbeat statuses (`0x4d54540`), `DailyLiner`
//!   (`state+0x488`) rotation/write/optional extra-flush (`state+0x532` &
//!   `0x64e0f88`), and monotonic elapsed seconds recorded under metric `0x16`
//!   (`"ExpensiveStatus"` via `0x64e8728` -> `0x57e73d0`).

use std::collections::{BTreeMap, BTreeSet};

use crate::round_progression::Address;

/// Round lag threshold (`0x7530` at `0x2e1246f`) above which a `(dest, source)`
/// validator pair is classified as disconnected.
pub const DISCONNECTED_ROUND_GAP: u64 = 30_000;

/// Number of upcoming rounds (`0x14` at `0x2e12dad`) queried into `next_proposers`.
pub const NEXT_PROPOSERS_WINDOW: usize = 20;

/// Validator-set finality horizon offset (`0x7d0` at `0x2e13024`).
pub const VALIDATOR_SET_FINAL_OFFSET: u64 = 2_000;

/// Execution-round finality horizon offset (`0xc8` at `0x2e13045`, before `+ 1`).
pub const EXECUTION_FINAL_OFFSET: u64 = 200;

/// Consensus latency metric discriminant (`0x16` at `0x2e1368d` -> `"ExpensiveStatus"`).
pub const EXPENSIVE_STATUS_METRIC_ID: u8 = 0x16;

/// Exact `.rodata` headline string at `0x616fb6` (119 B, preceded by the 1-byte
/// length prefix `0x77` at `0x616fb5`) logged at `state.rs:495:13`.
pub const DISCONNECTED_HOME_ALERT_PREFIX: &str = "found disconnected validator pairs (dest -> source -> last_round) where either source or destination is home validator\n";

/// Nanoseconds per second used in elapsed-time conversion (`0x458d50` = `1e9`).
const NANOS_PER_SEC: f64 = 1_000_000_000.0;

/// Seconds + sub-second nanoseconds pair matching `#115` `Timespec` / `NaiveDateTime`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct StatusTimestamp {
    pub secs: i64,
    pub nanos: u32,
}

/// `horizon_status` sub-struct serialized at `ExpensiveStatus+0x80..+0x90` (`0x2786e90`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HorizonStatus {
    /// `ExpensiveStatus+0x80`: `min(final_until, i64::MAX) - min(schedule_round, i64::MAX)`.
    pub horizon_margin: i64,
    /// `ExpensiveStatus+0x88`: `state+0x7f0`.
    pub n_queries_beyond_horizon: u64,
}

/// Bucket rotation decision returned by `DailyLiner::rotation` (`0x1546570`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RotationPlan {
    pub date: u32,
    pub hour: Option<u8>,
    pub path: String,
}

/// Subset of `DailyLiner` (`state+0x488..+0x533`) mutated by `0x2e11b00`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StatusLinerState {
    /// Whether `DailyLiner.stream` (`state+0x4d0`) is `Some(_)`.
    pub stream_open: bool,
    /// `DailyLiner.date` (`state+0x520`).
    pub date: u32,
    /// `DailyLiner.last_time` (`state+0x524..+0x530`).
    pub last_time: StatusTimestamp,
    /// `DailyLiner.hour` (`state+0x530..+0x532`).
    pub hour: Option<u8>,
    /// `DailyLiner.extra_flush` (`state+0x532`).
    pub extra_flush: bool,
}

/// Subset of consensus `State` (`%r14`) read and mutated by `0x2e11b00`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExpensiveStatusState {
    /// `state+0xbc0..+0xbd4`
    pub home_validator: Address,
    /// `state+0xbd5` (`0` = `Chain::Local`, non-zero = non-local chain)
    pub chain_byte: u8,
    /// `state+0xae0`
    pub round: u64,
    /// `state+0x380`
    pub last_commit_round: u64,
    /// `state+0x750`
    pub high_qc_round: u64,
    /// `state+0x760`
    pub schedule_round: u64,
    /// `state+0x7a8`
    pub validator_set_round: u64,
    /// `state+0x7e8`
    pub execution_round: u64,
    /// `state+0x7f0`
    pub n_queries_beyond_horizon: u64,
    /// `state+0x9a8`: `dest -> (source -> last_round)`.
    /// Note: `0x2e1244c` + `0x2e12454` (`entry(source).or_default()`) inserts `0`
    /// for active `source` validators missing from an existing `dest` inner map.
    pub peer_last_rounds: BTreeMap<Address, BTreeMap<Address, u64>>,
    /// `state+0x488..+0x533`
    pub liner: StatusLinerState,
}

/// The `0xd0`-byte `ExpensiveStatus` snapshot built at `0x358(%rsp)` and passed
/// to `DailyLiner` writer `0x25ef620` (`0x2e13c40`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExpensiveStatusSnapshot {
    pub home_validator: Address,
    pub round: u64,
    pub last_commit_round: u64,
    pub qc_round: u64,
    pub execution_round: u64,
    pub final_until: u64,
    pub horizon_status: HorizonStatus,
    pub current_stakes_handle: Option<u64>,
    pub current_jailed_validators: Option<BTreeSet<Address>>,
    pub next_proposers: Vec<Option<Address>>,
    pub validators_missing_heartbeat: BTreeSet<Address>,
    pub disconnected_validators: BTreeMap<Address, BTreeMap<Address, u64>>,
    pub heartbeat_statuses_handle: u64,
}

/// Which of the two inlined `AwsName::assert_non_local_chain` sites triggered
/// the `Chain::Local` (`aws_name.rs:213:29`) panic.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NonLocalChainSite {
    /// `0x2e12c56..0x2e12c75` / `0x2e13a38` (non-empty `disconnected_validators`).
    DisconnectedPairs,
    /// `0x2e12fcc..0x2e12feb` / `0x2e13a1a` (non-empty low-heartbeat result `0x4d55cc0`).
    LowHeartbeat,
}

/// Non-`Ok(())` outcomes of `0x2e11b00`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExpensiveStatusError {
    /// Propagated `Err` discriminant (`0..=45`) from `validators(last_commit_round)` (`0x64e8708`).
    ValidatorsLookupFailed { tag: u8 },
    /// Inlined `AwsName::assert_non_local_chain(Chain::Local)` (`unimplemented!()` at `aws_name.rs:213`).
    LocalChainUnimplemented { site: NonLocalChainSite },
}

/// Observable summary returned on `Ok(())` (`sret` niche byte `0x2e`).
#[derive(Clone, Debug, PartialEq)]
pub struct ExpensiveStatusReport {
    pub snapshot: ExpensiveStatusSnapshot,
    pub affected_validators: BTreeSet<Address>,
    pub home_disconnected_validators: BTreeMap<Address, BTreeMap<Address, u64>>,
    pub logged_home_alert: bool,
    pub wrote_liner: bool,
    pub rotated_liner: bool,
    pub flushed_liner: bool,
    pub elapsed_secs: f64,
}

/// External runtime, clock, validator-history, liner, and metrics boundaries
/// invoked by `0x2e11b00`.
pub trait ExpensiveStatusProvider {
    /// `0x5c842e0(CLOCK_MONOTONIC = 1)`.
    fn monotonic_now(&mut self) -> StatusTimestamp;

    /// `0x64e8738` (`0x595c3a0`): `ValidatorSetHistory::jailed_validators`.
    fn jailed_validators(&mut self, lookup_round: u64) -> Result<BTreeSet<Address>, u8>;

    /// `0x64e8708` (`0x595c270`): `ValidatorSetHistory::validators`.
    fn active_validators(&mut self, lookup_round: u64) -> Result<BTreeSet<Address>, u8>;

    /// Forces `STATIC_CONFIG` (`0x64e0918` + `0x50` via `0x64df9f0`) when still uninitialized.
    fn force_static_config(&mut self);

    /// `0x64e0b18` (`0x150b310`): `state.rs:495:13` disconnected home-validator alert.
    fn log_home_disconnected(
        &mut self,
        round: u64,
        affected: &BTreeSet<Address>,
        home_disconnected: &BTreeMap<Address, BTreeMap<Address, u64>>,
    );

    /// `0x64e86f0` (`0x595cb30`): `ValidatorSetHistory::proposer(round, schedule_round)`.
    fn proposer_for_round(&mut self, round: u64, schedule_round: u64) -> Result<Address, u8>;

    /// `0x4d55cc0`: collects active validators with heartbeat metric `<= 100` (`0x64`).
    /// Returns the resulting entry count (tested against zero at `0x2e12fc1`).
    fn low_heartbeat_count(&mut self, active_validators: &BTreeSet<Address>) -> usize;

    /// `0x64e64b0` (`0x595e5c0`): `ValidatorSetHistory::stakes(lookup_round)`.
    fn current_stakes(&mut self, lookup_round: u64) -> Result<u64, u8>;

    /// `0x64e0990` (`0x1629690`): UTC wall-clock `Time::now()`.
    fn wall_time_now(&mut self) -> StatusTimestamp;

    /// `0x4d54540`: computes `heartbeat_statuses` at wall-clock `now`.
    fn collect_heartbeat_statuses(&mut self, now: StatusTimestamp) -> u64;

    /// `0x64e0f80` (`0x1546570`): `DailyLiner::rotation(&self.liner, &now)`.
    fn liner_rotation(
        &mut self,
        liner: &StatusLinerState,
        now: StatusTimestamp,
    ) -> Option<RotationPlan>;

    /// `0x64e0020` (`0x14c3b30`): opens a replacement `RecordWriter` for `path`.
    fn liner_open_writer(&mut self, path: &str);

    /// `0x25ef620`: serializes `(now, snapshot)` as a JSON line to `DailyLiner.stream`.
    fn liner_write_status(&mut self, now: StatusTimestamp, snapshot: &ExpensiveStatusSnapshot);

    /// `0x64e0f88` (`0x64ffe50`): process-wide `EXTRA_FLUSH` flag.
    fn global_extra_flush_enabled(&self) -> bool;

    /// `0x14c3950` + `0x1533e80`: flushes the active `BufWriter`, returning any error code.
    fn liner_flush(&mut self) -> Result<(), u64>;

    /// `0x64e8728` (`0x57e73d0`): records latency metric `metric_id` (`0x16`) under the metrics mutex.
    fn record_metric(&mut self, metric_id: u8, elapsed_secs: f64);
}

/// Pair disconnect predicate at `0x2e12469..0x2e12481`:
/// `self_round >= last_round && self_round - last_round >= 30_000`.
#[must_use]
pub const fn is_pair_disconnected(self_round: u64, last_round: u64) -> bool {
    match self_round.checked_sub(last_round) {
        Some(gap) => gap >= DISCONNECTED_ROUND_GAP,
        None => false,
    }
}

/// `final_until` calculation at `0x2e1300b..0x2e1308a`:
/// `max(validator_set_round.saturating_add(2000), execution_round.saturating_add(200).saturating_add(1))`.
#[must_use]
pub const fn compute_final_until(validator_set_round: u64, execution_round: u64) -> u64 {
    let from_stakes = validator_set_round.saturating_add(VALIDATOR_SET_FINAL_OFFSET);
    let from_exec = execution_round
        .saturating_add(EXECUTION_FINAL_OFFSET)
        .saturating_add(1);
    if from_exec > from_stakes {
        from_exec
    } else {
        from_stakes
    }
}

/// `horizon_status.horizon_margin` calculation at `0x2e13096..0x2e130b7` and `0x2e132bd`:
/// `min(final_until, i64::MAX) - min(schedule_round, i64::MAX)`.
#[must_use]
pub const fn compute_horizon_margin(final_until: u64, schedule_round: u64) -> i64 {
    let max_i64 = i64::MAX as u64;
    let clamped_final = if final_until < max_i64 {
        final_until
    } else {
        max_i64
    };
    let clamped_schedule = if schedule_round < max_i64 {
        schedule_round
    } else {
        max_i64
    };
    (clamped_final as i64) - (clamped_schedule as i64)
}

/// Elapsed monotonic seconds computed by `0x5c84210` (`sub_timespec`) +
/// `0x2e13613..0x2e1366f` (`Duration::as_secs_f64` with `+Inf`/NaN clamped to `0.0`).
#[must_use]
pub fn monotonic_elapsed_secs(start: StatusTimestamp, end: StatusTimestamp) -> f64 {
    if end.secs < start.secs || (end.secs == start.secs && end.nanos < start.nanos) {
        return 0.0;
    }
    let (secs, nanos) = if end.nanos >= start.nanos {
        (
            end.secs.wrapping_sub(start.secs) as u64,
            end.nanos - start.nanos,
        )
    } else {
        (
            end.secs.wrapping_sub(start.secs).wrapping_sub(1) as u64,
            end.nanos.wrapping_add(1_000_000_000) - start.nanos,
        )
    };
    let elapsed = (secs as f64) + (f64::from(nanos) / NANOS_PER_SEC);
    if elapsed.is_infinite() || elapsed.is_nan() {
        0.0
    } else {
        elapsed
    }
}

fn check_non_local_chain(
    chain_byte: u8,
    site: NonLocalChainSite,
    provider: &mut impl ExpensiveStatusProvider,
) -> Result<(), ExpensiveStatusError> {
    provider.force_static_config();
    if chain_byte == 0 {
        return Err(ExpensiveStatusError::LocalChainUnimplemented { site });
    }
    Ok(())
}

/// Reconstructs `#115` `0x2e11b00..0x2e13c3a` (`node/src/consensus/state.rs`).
pub fn write_expensive_status(
    state: &mut ExpensiveStatusState,
    provider: &mut impl ExpensiveStatusProvider,
) -> Result<ExpensiveStatusReport, ExpensiveStatusError> {
    let start_instant = provider.monotonic_now();
    let lookup_round = state.last_commit_round;

    // 0x2e11b5b: jailed_validators errors are dropped and normalized to None.
    let current_jailed_validators = provider.jailed_validators(lookup_round).ok();

    // 0x2e11bf5: active validators errors return immediately without writing or metrics.
    let active_validators = provider
        .active_validators(lookup_round)
        .map_err(|tag| ExpensiveStatusError::ValidatorsLookupFailed { tag })?;

    let mut validators_missing_heartbeat = BTreeSet::new();
    let mut disconnected_validators: BTreeMap<Address, BTreeMap<Address, u64>> = BTreeMap::new();
    let mut affected_validators = BTreeSet::new();
    let mut home_disconnected_validators: BTreeMap<Address, BTreeMap<Address, u64>> =
        BTreeMap::new();

    // 0x2e11cae..0x2e12c4a: pairwise connectivity scan over active validators.
    if !active_validators.is_empty() {
        for &dest in &active_validators {
            let Some(dest_sources) = state.peer_last_rounds.get_mut(&dest) else {
                validators_missing_heartbeat.insert(dest);
                continue;
            };

            for &source in &active_validators {
                // 0x2e1244c + 0x2e12454: entry(source).or_default() inserts 0 if absent.
                let last_round = *dest_sources.entry(source).or_default();
                if !is_pair_disconnected(state.round, last_round) {
                    continue;
                }
                if let Some(ref jailed) = current_jailed_validators
                    && (jailed.contains(&source) || jailed.contains(&dest))
                {
                    continue;
                }

                disconnected_validators
                    .entry(dest)
                    .or_default()
                    .insert(source, last_round);
                affected_validators.insert(dest);
                affected_validators.insert(source);

                if source == state.home_validator || dest == state.home_validator {
                    home_disconnected_validators
                        .entry(dest)
                        .or_default()
                        .insert(source, last_round);
                }
            }
        }
    }

    // 0x2e12c4b..0x2e12c75: non-local chain guard if any pair is disconnected.
    if !disconnected_validators.is_empty() {
        check_non_local_chain(
            state.chain_byte,
            NonLocalChainSite::DisconnectedPairs,
            provider,
        )?;
    }

    // 0x2e12c76..0x2e12d6d: state.rs:495:13 alert if home_validator is affected.
    let logged_home_alert = !home_disconnected_validators.is_empty();
    if logged_home_alert {
        provider.log_home_disconnected(
            state.round,
            &affected_validators,
            &home_disconnected_validators,
        );
    }

    // 0x2e12d6d..0x2e12f1e: 20 upcoming proposers with saturating round increment.
    let mut next_proposers = Vec::with_capacity(NEXT_PROPOSERS_WINDOW);
    let mut query_round = state.round;
    for _ in 0..NEXT_PROPOSERS_WINDOW {
        let proposer = provider
            .proposer_for_round(query_round, state.schedule_round)
            .ok();
        next_proposers.push(proposer);
        query_round = query_round.saturating_add(1);
    }

    // 0x2e12f1e..0x2e12feb: low-heartbeat filter (0x4d55cc0) + second chain guard.
    let low_heartbeat_entries = provider.low_heartbeat_count(&active_validators);
    if low_heartbeat_entries > 0 {
        check_non_local_chain(state.chain_byte, NonLocalChainSite::LowHeartbeat, provider)?;
    }

    // 0x2e1300b..0x2e130c4 & 0x2e132bd: final_until and horizon_status.
    let final_until = compute_final_until(state.validator_set_round, state.execution_round);
    let horizon_status = HorizonStatus {
        horizon_margin: compute_horizon_margin(final_until, state.schedule_round),
        n_queries_beyond_horizon: state.n_queries_beyond_horizon,
    };

    // 0x2e130c7..0x2e1312a: current_stakes errors are dropped and normalized to None.
    let current_stakes_handle = provider.current_stakes(lookup_round).ok();

    // 0x2e1318a..0x2e132b8: wall-clock timestamp + heartbeat_statuses (0x4d54540).
    let heartbeat_now = provider.wall_time_now();
    let heartbeat_statuses_handle = provider.collect_heartbeat_statuses(heartbeat_now);

    let snapshot = ExpensiveStatusSnapshot {
        home_validator: state.home_validator,
        round: state.round,
        last_commit_round: state.last_commit_round,
        qc_round: state.high_qc_round,
        execution_round: state.execution_round,
        final_until,
        horizon_status,
        current_stakes_handle,
        current_jailed_validators,
        next_proposers,
        validators_missing_heartbeat,
        disconnected_validators,
        heartbeat_statuses_handle,
    };

    // 0x2e133c2..0x2e135bb: second wall-clock sample + DailyLiner rotation/write/flush.
    let write_now = provider.wall_time_now();
    let rotation = provider.liner_rotation(&state.liner, write_now);
    let mut rotated_liner = false;
    let mut wrote_liner = false;
    let mut flushed_liner = false;

    if state.liner.stream_open {
        if let Some(plan) = rotation {
            provider.liner_open_writer(&plan.path);
            state.liner.date = plan.date;
            state.liner.hour = plan.hour;
            rotated_liner = true;
        }
        provider.liner_write_status(write_now, &snapshot);
        state.liner.last_time = write_now;
        wrote_liner = true;

        if state.liner.extra_flush && provider.global_extra_flush_enabled() {
            let _ = provider.liner_flush();
            flushed_liner = true;
        }
    }

    // 0x2e135ce..0x2e136a7: monotonic elapsed seconds + metric 0x16 ("ExpensiveStatus").
    let end_instant = provider.monotonic_now();
    let elapsed_secs = monotonic_elapsed_secs(start_instant, end_instant);
    provider.record_metric(EXPENSIVE_STATUS_METRIC_ID, elapsed_secs);

    Ok(ExpensiveStatusReport {
        snapshot,
        affected_validators,
        home_disconnected_validators,
        logged_home_alert,
        wrote_liner,
        rotated_liner,
        flushed_liner,
        elapsed_secs,
    })
}
