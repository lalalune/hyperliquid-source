RE-001 #115: seconds since an Instant, non-finite read as zero (0x15642f0)
=========================================================================

Issue #3906, lane foundation-p01. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The captured node was only read, never executed.

Result
------

**1 new window, 165 bytes (0x15642f0..0x1564395). The compiled function has the FDE's length and every byte outside
the 7 relocation fields is equal (137 bytes).** Builds with 16 and 1 codegen units give the same body (offline.log).
The repository matcher names both callees, `Timespec::now` (0x5c842e0) and `Timespec::sub_timespec` (0x5c84210),
and checks the f64 constants (1e9, +inf, the u64-to-f64 conversion masks).

    pub fn elapsed_secs(start: Instant) -> f64 {
        let x = start.elapsed().as_secs_f64();
        if x.is_finite() { x } else { 0.0 }
    }

Observations
------------

- The wrapper takes the Instant in rdi/esi, reads CLOCK_MONOTONIC (id 1), and calls sub_timespec; on `Err` (start in
  the future) it computes 0.0. `ucomisd` against +inf followed by `jne` returns 0.0 when the value equals +inf or is
  NaN (unordered sets ZF), which is `Float::is_finite` for a value LLVM knows is not negative.
- The function is reached only through slot 0x64e1230 from nine call sites in six FDEs (listed in
  RE-001-i3906-foundation-ownership-elapsed-abi). The owner table lists it as `component:foundation` (inventory).
- RE-001-node115-part-foundation-18-proof described the arithmetic earlier with a 95-byte Instant wrapper; this packet
  gives the complete function.
- Callees: `Timespec::sub_timespec` has the body of the compiled function; `Timespec::now` does not under the strict
  matcher (std, registered elsewhere, not claimed here).

Negative result
---------------

- `--features base/eq`, ``if x == f64::INFINITY { 0.0 } else { x }``: 147 bytes, 68 differ outside relocations.
  Other spellings of the elapsed time (`Instant::now().duration_since(start)`, `saturating_duration_since`) were
  tried only in a scratch build and are not part of this evidence; which one the source used is not settled.

Reproduce
---------

    research/work-items/RE-001-node115-foundation-elapsed-seconds/build.sh BUILD/el16 16
    research/work-items/RE-001-node115-foundation-elapsed-seconds/build.sh BUILD/el1 1
    research/work-items/RE-001-node115-foundation-elapsed-seconds/build.sh BUILD/elc 16 --features base/eq
    python3 research/work-items/RE-001-node115-foundation-elapsed-seconds/replay.py BUILD/el16 BUILD/el1
    python3 research/work-items/RE-001-node115-foundation-elapsed-seconds/replay.py --control BUILD/elc
    python3 research/work-items/RE-001-node115-foundation-elapsed-seconds/replay.py
    python3 research/work-items/RE-001-node115-foundation-elapsed-seconds/register.py

tests/test_foundation_elapsed_seconds_115.py rechecks the retained body against #115 without a build.
