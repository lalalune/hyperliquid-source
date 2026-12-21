//! Node #115 `tracker_record_vote` twins (`0x27606d0` / `0x2760bc0`, 1,260 B each) and their
//! companion watermark/schedule/seal/prune helpers (`0x27605d0` / `0x27604d0`, 253 B each).
//!
//! Independently authored from offline `#115` machine-code emulation in
//! `research/work-items/RE-009-i3923-tracker-record-vote-emulation-115`.

use std::collections::BTreeSet;

use node115_digest_reference_handoff::Digest;

use super::{HashSignatureTracker, PRUNE_WINDOW_HEIGHTS};

/// `Result<bool, _>::Ok` wire tag (`0x1a2`) returned at `[out]` (`0x2760b45`, `0x27608d1`).
pub const TRACKER_RECORD_OK_TAG: u16 = 0x01a2;

/// `Result<bool, _>::Err` unauthorized wire tag (`0x95`) returned at `[out]` (`0x2760b62`).
pub const TRACKER_RECORD_ERR_UNAUTHORIZED_TAG: u16 = 0x0095;

/// Report code (`mov edi, 0xa`) emitted by twin A (`0x27606d0`) at `0x2760966` and `0x2760b10`.
pub const REPORT_CODE_TWIN_A: u32 = 10;

/// Report code (`mov edi, 0xb`) emitted by twin B (`0x2760bc0`) at `0x2760e56` and `0x2761000`.
pub const REPORT_CODE_TWIN_B: u32 = 11;

/// `l1/src/abci/hash_signature_tracker.rs` line number for the prior-lookup report (`0x643b2f0`).
pub const REPORT_LINE_PRIOR_LOOKUP: u32 = 107;

/// `l1/src/abci/hash_signature_tracker.rs` line number for the replaced-digest mismatch report
/// (`0x643b308`).
pub const REPORT_LINE_REPLACED_MISMATCH: u32 = 123;

/// `l1/src/abci/hash_signature_tracker.rs` line number for schedule insert (`0x643b2c0`).
pub const LOCATION_LINE_SCHEDULE_INSERT: u32 = 174;

/// `l1/src/abci/hash_signature_tracker.rs` line number for prune (`0x643b2d8`).
pub const LOCATION_LINE_PRUNE_BELOW: u32 = 184;

/// Monomorphized copy selector for the two `#115` `tracker_record_vote` twins.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TrackerRecordTwin {
    /// Primary copy `0x27606d0` (`[0x27606d0, 0x2760bbc)`) calling `0x27605d0` with report code 10.
    TwinA,
    /// Secondary copy `0x2760bc0` (`[0x2760bc0, 0x27610ac)`) calling `0x27604d0` with report code 11.
    TwinB,
}

impl TrackerRecordTwin {
    /// Report code immediate passed in `edi` to `0x64e4ea8` (`0x4524e40`).
    pub const fn report_code(self) -> u32 {
        match self {
            Self::TwinA => REPORT_CODE_TWIN_A,
            Self::TwinB => REPORT_CODE_TWIN_B,
        }
    }
}

/// Caller message layout passed in `rdx` (plus `ecx` flag) to `0x27606d0` / `0x2760bc0`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TrackerVoteMessage {
    /// Vote block height (`[msg + 0x08]`).
    pub height: u64,
    /// Vote digest (`[msg + 0x10..+0x30]`).
    pub hash: Digest,
    /// Signature bytes forwarded to `predicate`, `recover`, and `check` (`[msg + 0x30..+0x70]`).
    pub signature: [u8; 64],
    /// 72-byte block payload copied from `[*msg + 0x00..+0x48]` and passed to `insert`.
    pub block_payload: [u8; 0x48],
    /// `u32` flag forwarded in `esi` to `predicate` (`0x64e6470`).
    pub flag: u32,
}

/// 54-byte `(Option<[u8; 32]>, Option<[u8; 20]>)` record assembled at `[rsp + 0x15a]` for `insert`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TrackerVoteRecord {
    pub checked_key: Option<[u8; 32]>,
    pub member_signer: Option<[u8; 20]>,
}

/// Diagnostic report emitted through GOT slot `0x64e4ea8` (`0x4524e40`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TrackerVoteReport {
    pub code: u32,
    pub line: u32,
}

/// Rejection returned by `0x27606d0` / `0x2760bc0` when `check` fails, the recovered signer is not
/// a validator-set member, and `predicate` is false (`[out] = 0x0095`, `[out + 2]` untouched).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TrackerRecordVoteError {
    Unauthorized,
}

impl TrackerRecordVoteError {
    /// Native `#115` 16-bit error discriminant (`0x0095`).
    pub const fn wire_tag(self) -> u16 {
        match self {
            Self::Unauthorized => TRACKER_RECORD_ERR_UNAUTHORIZED_TAG,
        }
    }
}

/// Ordered side-effect trace corresponding 1-for-1 to the `#115` callee invocations of
/// `0x27606d0`/`0x2760bc0` and their native `0x27605d0`/`0x27604d0` tail step.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TrackerVoteCallEvent {
    Predicate {
        flag: u32,
    },
    Recover,
    Check,
    DropCheckErr,
    PriorLookup {
        height: u64,
        hash: Digest,
    },
    Report {
        code: u32,
        line: u32,
    },
    DeallocPrior {
        cap: u64,
        bytes: u64,
    },
    Insert {
        height: u64,
        hash: Digest,
        record: TrackerVoteRecord,
        block_payload: [u8; 0x48],
    },
    OnceInit,
    ScheduleInsert {
        height: u64,
        line: u32,
    },
    PruneBelow {
        cutoff: u64,
        line: u32,
    },
    DeallocPruned {
        cap: u64,
        bytes: u64,
    },
    DropOld,
}

/// Full observable result of one `HashSignatureTracker::record_vote_115` invocation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TrackerRecordVoteOutcome {
    /// `Ok(true)` (`0x1a2`, flag `1`) on quorum transition, `Ok(false)` (`0x1a2`, flag `0`)
    /// otherwise, or `Err(Unauthorized)` (`0x95`, flag untouched).
    pub result: Result<bool, TrackerRecordVoteError>,
    pub events: Vec<TrackerVoteCallEvent>,
    pub reports: Vec<TrackerVoteReport>,
    pub prune_cutoff: Option<u64>,
    pub sealed_now: bool,
}

/// Boundary hooks matching the external callees of `#115` `0x27606d0`/`0x2760bc0` and
/// `0x27605d0`/`0x27604d0`.
pub trait TrackerRecordVoteHooks {
    /// GOT `0x64e6470` (`0x3c3a3f0`): privileged-signer predicate.
    fn predicate(&mut self, flag: u32, signature: &[u8; 64]) -> bool;

    /// GOT `0x64e4f18` (`0x3c3d240`): recover optional 20-byte signer address.
    fn recover_signer(&mut self, signature: &[u8; 64]) -> Option<[u8; 20]>;

    /// GOT `0x64e6478` (`0x36ca5b0`): check 32-byte validator key (`0x1a2` Ok vs Err tag).
    fn check_key(&mut self, signature: &[u8; 64]) -> Result<[u8; 32], u16>;

    /// `0x2bafce0` / `0x2baff80`: prior lookup returning `Option<cap>` (`None` = niche `1<<63`).
    fn prior_lookup(&mut self, height: u64, hash: &Digest) -> Option<u64>;

    /// `0x28aeac0` / `0x28b2f10`: insert vote record, returning `Option<old_hash>` (`None` = niche
    /// `(1<<63) + 1`).
    fn insert_vote(
        &mut self,
        height: u64,
        hash: &Digest,
        record: TrackerVoteRecord,
        block_payload: &[u8; 0x48],
    ) -> Option<Digest>;

    /// Cold `Once` state (`0x64f01d8`) inspected by `0x27605d0` / `0x27604d0`.
    fn once_pending(&self) -> bool {
        false
    }

    /// Capacity word of the `Vec<u64>` returned by `0x28ac490` / `0x28aced0` prune.
    fn prune_returned_cap(&mut self, _cutoff: u64) -> u64 {
        0
    }
}

impl HashSignatureTracker {
    /// Execute the faithful `#115` `tracker_record_vote` pipeline (`0x27606d0` / `0x2760bc0`)
    /// together with its native post-transition watermark/schedule/seal/prune step
    /// (`0x27605d0` / `0x27604d0`).
    pub fn record_vote_115<H: TrackerRecordVoteHooks>(
        &mut self,
        twin: TrackerRecordTwin,
        msg: &TrackerVoteMessage,
        validators: &BTreeSet<[u8; 20]>,
        boundary_height: u64,
        hooks: &mut H,
    ) -> TrackerRecordVoteOutcome {
        let mut events = Vec::new();
        let mut reports = Vec::new();

        // 1. Predicate check (GOT 0x64e6470 -> 0x3c3a3f0)
        events.push(TrackerVoteCallEvent::Predicate { flag: msg.flag });
        let pred = hooks.predicate(msg.flag, &msg.signature);

        // 2. Pre-seal optional boundary digest store (0x2760742..0x2760780):
        //    fires BEFORE recover/check and even when the vote exits early.
        if !self.seal_marker && msg.height == boundary_height && pred {
            self.boundary_digest = Some(msg.hash);
        }

        // 3. Signer recovery (GOT 0x64e4f18 -> 0x3c3d240) + BTreeSet<[u8; 20]> membership lookup
        events.push(TrackerVoteCallEvent::Recover);
        let recovered = hooks.recover_signer(&msg.signature);
        let member_signer = recovered.filter(|addr| validators.contains(addr));

        // 4. Validator-key check (GOT 0x64e6478 -> 0x36ca5b0) + error drop (0x277e390)
        events.push(TrackerVoteCallEvent::Check);
        let checked_key = match hooks.check_key(&msg.signature) {
            Ok(key32) => Some(key32),
            Err(_) => {
                events.push(TrackerVoteCallEvent::DropCheckErr);
                if member_signer.is_none() {
                    let result = if pred {
                        Ok(false)
                    } else {
                        Err(TrackerRecordVoteError::Unauthorized)
                    };
                    return TrackerRecordVoteOutcome {
                        result,
                        events,
                        reports,
                        prune_cutoff: None,
                        sealed_now: false,
                    };
                }
                None
            }
        };

        // 5. Prior lookup (0x2bafce0 / 0x2baff80) + line 107 report + Vec<[u8; 32]> dealloc
        events.push(TrackerVoteCallEvent::PriorLookup {
            height: msg.height,
            hash: msg.hash,
        });
        if let Some(cap) = hooks.prior_lookup(msg.height, &msg.hash) {
            let report = TrackerVoteReport {
                code: twin.report_code(),
                line: REPORT_LINE_PRIOR_LOOKUP,
            };
            reports.push(report);
            events.push(TrackerVoteCallEvent::Report {
                code: report.code,
                line: report.line,
            });
            if cap != 0 {
                events.push(TrackerVoteCallEvent::DeallocPrior {
                    cap,
                    bytes: cap.wrapping_shl(5),
                });
            }
        }

        // 6. Insert 54-byte (Option<[u8; 32]>, Option<[u8; 20]>) + 0x48-byte block payload
        let record = TrackerVoteRecord {
            checked_key,
            member_signer,
        };
        events.push(TrackerVoteCallEvent::Insert {
            height: msg.height,
            hash: msg.hash,
            record,
            block_payload: msg.block_payload,
        });
        let Some(old_hash) = hooks.insert_vote(msg.height, &msg.hash, record, &msg.block_payload)
        else {
            return TrackerRecordVoteOutcome {
                result: Ok(false),
                events,
                reports,
                prune_cutoff: None,
                sealed_now: false,
            };
        };

        // 7. Replaced/selected digest mismatch report (line 123, SSE pcmpeqb+pand+pmovmskb)
        if old_hash != msg.hash {
            let report = TrackerVoteReport {
                code: twin.report_code(),
                line: REPORT_LINE_REPLACED_MISMATCH,
            };
            reports.push(report);
            events.push(TrackerVoteCallEvent::Report {
                code: report.code,
                line: report.line,
            });
        }

        // 8. Companion watermark/schedule/seal/prune step (0x27605d0 / 0x27604d0)
        self.max_watermark = self.max_watermark.max(msg.height);
        if hooks.once_pending() {
            events.push(TrackerVoteCallEvent::OnceInit);
        }
        self.pending_heights.insert(msg.height);
        events.push(TrackerVoteCallEvent::ScheduleInsert {
            height: msg.height,
            line: LOCATION_LINE_SCHEDULE_INSERT,
        });
        let sealed_now = msg.height == boundary_height;
        if sealed_now {
            self.seal_marker = true;
            self.boundary_digest = None;
        }
        let cutoff = msg.height.saturating_sub(PRUNE_WINDOW_HEIGHTS);
        self.prune_below(cutoff);
        events.push(TrackerVoteCallEvent::PruneBelow {
            cutoff,
            line: LOCATION_LINE_PRUNE_BELOW,
        });
        let prune_cap = hooks.prune_returned_cap(cutoff);
        if prune_cap != 0 {
            events.push(TrackerVoteCallEvent::DeallocPruned {
                cap: prune_cap,
                bytes: prune_cap.wrapping_shl(3),
            });
        }

        // 9. Drop replaced payload (0x277d220) and return Ok(true)
        events.push(TrackerVoteCallEvent::DropOld);
        TrackerRecordVoteOutcome {
            result: Ok(true),
            events,
            reports,
            prune_cutoff: Some(cutoff),
            sealed_now,
        }
    }
}
