RE-001-node115-median-rate-bucket-run
=====================================

Node #115 (Linux x86-64, SHA-256 a6e2897c...5301), issue #3928 (found on the staking-p01 part list; neither
function is staking code).

Result
------
probe.rs, built from source with rustc 1.95.0 by build.sh, matches two complete #115 functions (full
.eh_frame FDE extents) outside their relocation fields. offline.log holds the commands and their output.

| FDE | Bytes | Equal outside relocations | Relocations | Window | Component |
| --- | ---: | ---: | ---: | --- | --- |
| 0x3673a10..0x3673b80 | 368 | 360/360 | 2 | node115-i3928-exchange-median-rate-step-3673a10 (new) | exchange |
| 0x422c960..0x422cfee | 1,678 | 1,510/1,510 | 42 | node115-i3928-foundation-bucket-run-422c960 (new) | foundation |

Every relocation has the planned kind and symbol, and its #115 operand decodes to the planned destination
(verify.py PLAN tables). GOT slots are checked against their R_X86_64_RELATIVE values or GLOB_DAT names,
and the two Location records against their file, line and column. All 1,870 single-byte changes outside
the relocation fields are rejected. A second build from an empty directory gives the same body digests.
Both windows are new: overlaps.py reported 0 overlaps after registration.

Observations (from #115 bytes)
------------------------------
- 0x3673a10 is called from 0x2be6219, 0x54b0b6f and 0x54bd189 (owner table: lead exchange, all three
  callers exchange). At 0x2be6219 the name argument is the 21-byte .rodata string median_risk_free_rate
  (0x7bb4e3) and the state pointer is caller +0x37f0.
- 0x3673a10 converts the time (rsi) to Unix milliseconds floored at zero, divides by the qword at state
  +0x30 without a zero test, stores the quotient at +0x38 when it is larger and builds a BucketDecision
  (name, the 16-byte constant (0.01, 0.05) at 0x453530, due = quotient larger). It passes a six-word
  closure: state, time, a pointer to the (u64, u8) pair received in rdx/cl, pointers to the r8b flag and
  to the name, and a stack address that is never written. It returns what 0x422c960 returns.
- 0x422c960 is BucketDecision::run (src/node115-base/src/bucket_guard/timed.rs) with the same observer
  lookup 0x3704070, record 0x1547530, map cell 0x64efc58 and record Location base/src/bucket_guard.rs:118:21
  as the eight registered siblings of RE-001-node115-foundation-bucket-run (for example 0x422cff0).
  Its work: 0x36740c0(state, copy of the time) returns two vectors of 48-byte rows. When the second is not
  empty, each of its rows (until the NaiveDate niche at +0x20 reads zero) removes its 20-byte key from the
  L1Map at state +0x10 through 0x3ce7940, and the vector is freed; otherwise it is freed at the end of the
  closure. The first vector is collected in place into 32-byte (address, f64) pairs (0x3d5d140), passed with
  the (u64, u8) pair to 0x41f9720 through GOT slot 0x64ea688, and a Some result is stored as Some(f64) at
  state +0x0.
- In #115 the call from 0x3673a10 to 0x422c960 is a direct call between distant functions.

Inferences
----------
- Vote rows are ((address, rate), NaiveDateTime) and the map is L1Map<address, (f64, NaiveDateTime)>;
  0x36740c0 splits current votes from expired ones, and 0x41f9720 is a weighted median (its name is
  inferred from the bucket name, not observed).
- The period is a NonZeroU64 (no zero test; control zero-checked-period).
- The expired loop sits inside an is_empty test: an unguarded loop frees the vector in one place and gives
  a different body (control unguarded-loop).
- The work closure captures three more values than it uses; their uses are not visible in #115. The probe
  reproduces them with a dead cfg!(debug_assertions) block (a build device; control no-extra-captures).
- The caller and its run instance are probably in a binary crate. In a scratch build (not part of this
  evidence) the probe compiled as an rlib gave run default visibility and a GOT call (one byte longer);
  driver.rs therefore makes probe.rs a module of the binary.

Not claimed
-----------
- split and guardenv::weighted_median are stand-ins for 0x36740c0 and 0x41f9720 (call contracts only); the
  RiskFree struct is a repr(C) layout stand-in; guardenv.rs is copied from the bucket-run packet. These get
  no credit. The original names, the meaning of the flag and the extra captures, and the source text are
  not known. No gate in research/progress.json changes.

Reproduction
------------
    bash research/work-items/RE-001-node115-median-rate-bucket-run/build.sh "$TMPDIR/mr"
    python3 -B research/work-items/RE-001-node115-median-rate-bucket-run/verify.py "$TMPDIR/mr"
    python3 -B research/work-items/RE-001-node115-median-rate-bucket-run/verify.py --static
    bash research/work-items/RE-001-node115-median-rate-bucket-run/controls.sh "$TMPDIR/ctl"   (needs WORK/base = a build.sh OUT)
    python3 -B -m unittest tests.test_foundation_median_rate_bucket_run_115 -v

build.sh needs rustc 1.95.0 and builds the locked RE-001-node115-foundation-occurrences crates
(parking_lot, tikv-jemallocator) and src/node115-base (its own lock, thin LTO, overflow checks).
