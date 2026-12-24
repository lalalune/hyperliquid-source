RE-001 (issue 3906) | node 115 0x36740c0 vote split: partial (near miss, not registered)
========================================================================================

Target: Linux x86-64 node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Function: .eh_frame FDE 0x36740c0..0x367466d (1453 B, 313 instructions). Its only caller is the inlined
work closure of 0x422c960 (BucketDecision::run for median_risk_free_rate, see
RE-001-node115-median-rate-bucket-run, where this function is the split stand-in). This packet
registers no window and claims no match.

Observed (objdump of node 115, and offline.log for the rebuilt side)
--------------------------------------------------------------------
- Arguments: rdi = 48-byte result, rsi = the state (RiskFree layout of the median-rate probe), rdx = a
  copy of the time. The result is two Vecs of 48-byte rows; the first (result +0x00) receives the rows
  for which the test below is true, the second (+0x18) the others. Both Vecs are initialised (cap 0,
  dangling 8, len 0) before the period is read.
- Window: the qword at state +0x30 converted u64 -> f64, divided by 1000.0 (0x459a60), compared with
  +inf (0x459010) and replaced by 0 when equal, multiplied by 1.1 (0x459400), compared with +inf again;
  the result is kept in a stack slot defaulting to 0.0.
- Iteration over the L1Map at state +0x10: the VecDeque branch (cap niche i64::MIN selects the BTreeMap
  branch) walks both ring slices inline; the BTreeMap branch calls 0x37c3960
  (btree_map::Iter::next, registered node115-rsc-37c3960, 42 call sites in node 115).
- Per row: GOT calls 0x15ed960 (base cadence::duration_from_seconds of the window), inline nanosecond
  saturation at i64::MAX and TimeDelta::nanoseconds, GOT 0x162a9a0 (NaiveTime::overflowing_add_signed),
  TimeDelta range check, /86400, GOT 0x16290d0 (NaiveDate::add_days); a None result compares as the
  NaiveDateTime::MAX constant at 0x4679d0. Rows with (row time + window) > now go to the first Vec.
  This is the base Sample(t) + seconds of src/node115-base/src/time.rs compared with Sample(now).
- Pushes go through RawVec::grow_one (GOT 0x43bc3d0). Unwinding frees both Vecs.

Candidate source (split.rs)
---------------------------
Vecs first, then the window, then a for loop over the votes pushing ((A(addr), rate), time) rows.
offline.log: 312 instructions against 313, 1403 B against 1453 B. The remaining differences are the
block placement of the two infinity tests and the register choice of the loop (node 115 keeps
rsp+0x58 in rbx and i64::MAX in rbp).

Build device, stated: split.rs iterates through a local Votes enum whose BTreeMap branch calls a
never-inlined large_next wrapper. Control split-plain.rs (same body over L1Map::iter()) inlines
btree_map::Iter::next together with its unwrap_failed paths: 416 instructions, 1842 B (offline.log).
Node 115 does not inline it; why (codegen-unit placement or ThinLTO import) is not established, so
the wrapper only stands for that call.

Negative results from the scratch session (variants not kept in this packet, numbers not logged here):
Iterator::partition (window outside or inside the predicate) stays out of line in this probe;
is_infinite tests become branchless selects; for_each instead of the for loop and swapping the Vec
declarations do not close the gap.

Unknowns: the original source text, names, why btree next stays out of line, and the source shape that
gives the block placement of node 115. Next step: use the codegen-unit simulator
(research/work-items/RE-012-node115-tcp-write-polls/cgusim.py) to place btree next outside the split
unit without a wrapper.

Reproduction (from the repository root, Rust 1.95.0, cached crates):
    bash research/work-items/RE-001-node115-median-rate-bucket-run/build.sh OUT1
    DEPS=OUT1 bash research/work-items/RE-001-node115-p06-vote-split/build.sh OUT2
    DEPS=OUT1 SPLIT=research/work-items/RE-001-node115-p06-vote-split/split-plain.rs bash research/work-items/RE-001-node115-p06-vote-split/build.sh OUT3
