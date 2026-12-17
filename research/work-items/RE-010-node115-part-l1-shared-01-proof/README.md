# RE-010 #3914 · #115 delayed hour and owner collection counter

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested on ada01a7998f7d37a75afc1b06bcb7a4d156f4fbf with the accompanying
changes. Boat reported a missing Git object during sync. The assigned crate
had no diff against local origin/main b7afab26968638c5f50e58fd5f8796fe725a398a.
Neither that catalogue nor the base had entries for 3be8660, 2c75620,
3be7fc0 or 2a8ccc0. No new compiler identity candidate.

## Scope

In node115-agent-erase-state, lib.rs supplies Moment and erase using
node115-daycount-date. The tracker feature pulls in node115-nonce-key-decode
with tuple support. tracker.rs handles decoded writes and sweep, approval.rs
and approval/accounts.rs resolve names and account allowances, nonce.rs
handles admission and pruning, and cleanup.rs consumes pending keys.
The earlier agent-sweep packet starts with supplied owners and RE-010-i3929-agents
identifies the delayed hour. The crate lacked the caller decision and
counter transition. Use advance_sweep after consume_pending. Some(old)
selects collection with old, followed by sweep_agents with its result.

## Observations

See offline.log for instruction bytes, resolved calls and FDE extents
from .eh_frame. In the caller starting at 0x2bdf8f0 the pending call
at 0x2be3ecd precedes two duration arguments (10,0). The zero fraction
branch at 0x162a171 selects subtraction from zero at 0x162a1a7.
The helper at 0x162a9a0 adds signed seconds, including an extra second
at 0x162aaa8 for leap nanos on this path, and normalizes by 86400.
Both date checks select 0x7bd538 (packed 1970 day 1, midnight) on
failure or a signed date below 0xf6401a. For valid seconds the multiply
and shift at 0x1567ae2 compute hour, verified over all 86400 inputs.
Equality at 0x2be3fef skips directly to 0x2be4243, bypassing collection
and 0x2be4149 through slot 0x64e7908.

0x2be4010 saves exchange +0x4230 to stack +0x300. INC and CMOVNE
select the increment or all ones on wrap. For this n the high product
with 0xcccccccccccccccd shifted right two gives floor(n/5).
Clearing its bottom three bits gives 8 * floor(n/40). LEA multiplies
by five before subtraction. The store therefore takes n modulo 40,
including 15 for saturated MAX. RDX to 0x2a8ccc0 points to the saved
original value. Skipping multiple hours still makes one update.

## Interpretation and limits

Previous and current clock names follow the earlier block analysis.
A valid leap extension can only occur at second 59, so its extra second
cannot change the delayed hour. The verifier uses decoded constants and
a hand-derived arithmetic model for valid Moments, including epoch clamp.
It checks every adjacent second across three days, leap transitions,
equal hours across days, backwards time and counter extremes. Changing
only the second MOV immediate to 11 in memory changes 215 outputs.
The model assumes normal returns and the existing calendar projection.
No captured code runs. Owner filtering inside 0x2a8ccc0, integration into
hl-node, full caller equivalence and byte registration remain open.
The earlier expiry partial's register mismatch remains unresolved.

## Evidence

Change types: non-ui

Test results: make doctor and make verify passed on base. tests.log records
release results and tool versions. Integration reviewer owns full suite and sync.

Proof of change: base required callers to supply the sweep decision. The new
tracker API returns the pre-update value or None and stores the next value.
263772 comparisons passed. Replay from the repository root with work/ present.

```sh
S=src/node115-agent-erase-state
P=research/work-items/RE-010-node115-part-l1-shared-01-proof
cargo +1.95.0 fmt --manifest-path "$S/Cargo.toml" -- --check
cargo +1.95.0 test --offline --locked --release -j2 --features tracker --manifest-path "$S/Cargo.toml" --target-dir work/shared01
python3 "$P/verify.py" >work/shared01-replay.log
cmp "$P/offline.log" work/shared01-replay.log
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

## Preserved input for earlier replays

The original [src/node115-agent-erase-state/lib.rs](lib.rs-before.txt) is preserved byte for byte for the
1 prior packet manifests that pinned it. Their SHA-256 values are unchanged.
The integration check uses this snapshot for the older comparisons and
the current Rust source for the new tests.

## Preserved input for earlier replays

The original [src/node115-agent-erase-state/tests/sweep.rs](sweep.rs-before.txt) is preserved byte for byte for the
1 prior packet manifests that pinned it. Their SHA-256 values are unchanged.
The integration check uses this snapshot for the older comparisons and
the current Rust source for the new tests.

## Preserved input for earlier replays

The original [src/node115-agent-erase-state/cleanup.rs](cleanup.rs-before.txt) is preserved byte for byte for the
1 prior packet manifests that pinned it. Their SHA-256 values are unchanged.
The integration check uses this snapshot for the older comparisons and
the current Rust source for the new tests.
