RE-001 #115: 180-second start grace predicate (0x1547310)
=========================================================

Issue #3906, lane foundation-p01. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The captured node was only read, never executed.

Result
------

**1 new window, 433 bytes (0x1547310..0x15474c1). The compiled function has the FDE's length and every byte outside
the 16 relocation fields is equal (369 bytes)** with 16 codegen units, the split #115 was built with. A build with
1 codegen unit inlines differently and does not match (369 bytes; below).
The earlier packet RE-001-i3906-foundation-ownership-grace-predicate described this predicate with a hand-written
model of 338 bytes (an extent mismatch); this packet compiles it from the repository's own time types.

    use node115_base::time::{NaiveDateTime, Sample, utc_now};
    static STARTED: LazyLock<NaiveDateTime> = LazyLock::new(utc_now);

    pub fn in_start_grace() -> bool {
        utc_now() < (Sample(*STARTED) + 180.0).0
    }

`Sample` and its saturating `Add<f64>` are
[src/node115-base/src/time.rs](../../../src/node115-base/src/time.rs), unchanged; the harness builds them with the
vendored chrono 0.4.38 and the dependency lock of RE-012-node115-utc-cadence-order (pruned to the crates used).

How the 16 fields are checked (replay.py)
-----------------------------------------

- 11 fields go through the shared matcher of RE-002-node115-elf-json-struct-readers: the GOT slots of the callees
  resolve in #115 to `Utc::now` 0x1629690, `duration_from_seconds` 0x15ed960,
  `NaiveTime::overflowing_add_signed` 0x162a9a0, `NaiveDate::add_days` 0x16290d0 and `Once::call` 0x5c87d50;
  the constants 180.0 and `NaiveDateTime::MAX` (three words) are compared by value; the Once callback vtable is
  compared word by word (drop 0, size 8, align 8, both closure slots by name).
- 1 field is the std panic Location of once.rs. Its file is the absolute `/rustc/<commit>/library/std/...` path,
  which the shared check (a relative suffix) does not accept, so replay.py compares the whole path, line 219 and
  column 20 exactly.
- 5 fields reference the static `STARTED` at in-symbol offsets +0x10 (Once state), +0x8, +0x0, +0x0 and +0x10.
  replay.py reads those offsets from the build's relocations and requires that all five resolve in #115 to one
  base, 0x64f00f0. That base is an inference check, not a link: no value from #115 is written into the body.
  The #115 relocation at 0x64f00f0 (the lazy cell's initial function) points to 0x1567a40, the `utc_now` wrapper
  documented in time.rs.

Observations
------------

- The clock is read (0x154731d) before the lazy state test (0x1547323), and the comparison is the branchy
  lexicographic chain of the derived `NaiveDateTime` order (date signed, then seconds and fraction unsigned),
  with the current time as the left operand.
- #115 reaches the function only through the GOT-style slot 0x64e0b50; its one call site is 0x150b40a, in an
  unregistered function. Owner: `foundation` (base time helpers; every callee window is foundation).
- The 7 referenced functions are registered elsewhere; none has the body of this build under the strict matcher,
  and this packet claims none of them.

Negative result
---------------

- One codegen unit: 369 bytes, 297 differ outside relocations (offline.log). The match depends on the unit split.
- `--features ord`, `Sample(utc_now()) < Sample(*STARTED) + 180.0` (the `Ord` of `Sample`): 445 bytes, see
  offline.log. A first scratch form, `let now = Sample(utc_now()); Sample(*STARTED) + 180.0 > now`, also gave
  445 bytes (scratch build only, not part of this evidence).

Reproduce
---------

    research/work-items/RE-001-node115-foundation-start-grace/build.sh BUILD/sg16 16
    research/work-items/RE-001-node115-foundation-start-grace/build.sh BUILD/sg1 1
    research/work-items/RE-001-node115-foundation-start-grace/build.sh BUILD/sgc 16 --features ord
    python3 research/work-items/RE-001-node115-foundation-start-grace/replay.py BUILD/sg16
    python3 research/work-items/RE-001-node115-foundation-start-grace/replay.py --control BUILD/sg1 BUILD/sgc
    python3 research/work-items/RE-001-node115-foundation-start-grace/replay.py
    python3 research/work-items/RE-001-node115-foundation-start-grace/register.py

Use a fresh BUILD directory: build.sh copies every object of the target directory.
tests/test_foundation_start_grace_115.py rechecks the retained body against #115 without a build.
