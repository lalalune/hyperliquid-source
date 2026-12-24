RE-001 (issue 3906) | node 115 vote splits: 0x3673b80 matches outside relocations, 0x36740c0 partial
===================================================================================================

Target: Linux x86-64 node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Rebuilt with rustc 1.95.0 in the probe of RE-001-node115-median-rate-bucket-run (thin LTO, 16 codegen
units, jemalloc, chrono 0.4.38): build.sh copies that probe, splices split.rs into it (splice.py) and
appends up_push.rs to its guardenv.rs. compare.py prints every number below; offline.log is its raw log.

| node extent | bytes | result | window |
| --- | --- | --- | --- |
| 0x3673b80..0x36740bb | 1339 | 296/296 instructions, 0 bytes differ outside 14 relocation fields | node115-p06-vote-split-3673b80 (new, foundation) |
| 0x36740c0..0x367466d | 1453 | 316 against 313 instructions, 1469 B: near miss | none |

What the code does (observed)
-----------------------------
- Both take a 48-byte out pointer, the vote map and a by-value time (passed by pointer). They create two
  empty Vecs, walk an L1Map<[u8; 20], (f64, NaiveDateTime)> (VecDeque ring slices inline, BTreeMap
  branch through a call to btree_map::Iter::next at 0x37c3960), copy each (address, (rate, time)) row
  and push it to the first Vec when (time + window) > now and to the second otherwise, using base
  Sample(t) + seconds (src/node115-base/src/time.rs: duration_from_seconds 0x15ed960, saturating
  nanoseconds, NaiveTime::overflowing_add_signed 0x162a9a0, NaiveDate::add_days 0x16290d0,
  NaiveDateTime::MAX 0x4679d0 on overflow). Pushes call RawVec::grow_one 0x43bc3d0 through the GOT.
- 0x3673b80: the map is the second argument and the window is the constant 10.0 (0x4593e8). Its only
  caller is 0x422d487 in the BucketDecision::run instance 0x422d420, which is called from 0x366ee4f with
  the 26-byte name median_reference_oracle_px (0x79d28c) and the (0.01, 0.05) pair. Owner table
  (RE-001-node115-function-owners): lead foundation (callers-first-party); registered as foundation.
- 0x36740c0: the state is the second argument (map at +0x10), the window is
  finite(finite(period / 1000.0) * 1.1) with the period at +0x30; it is the split stand-in of the
  median_risk_free_rate packet (called from 0x422c960).

Source facts found by building (offline.log controls, all on 0x3673b80)
------------------------------------------------------------------------
- The rows are copied out of the iterator first (let (a, v) = (*a, *v)) and pushed as (a, v) in each
  branch; control ref-rows (push((*a, *v)) from the references) differs.
- The expired Vec is declared before the kept Vec; control kept-first swaps their stack slots.
- Build device 1, up_push.rs: a never-inlined push of the same row type in the upstream guardenv crate
  makes rustc call that crate's grow_one through the GOT, as node 115 does; control NOUP=1 gives direct
  calls (5 instead of 6 bytes each). Which crate holds the instance in node 115 is not known.
- Build device 2, Votes / large_next in split.rs: a local copy of the L1Map iterator whose BTreeMap
  branch calls a never-inlined wrapper. The wrapper is the relocation target that stands for 0x37c3960
  (the node calls btree_map::Iter::next directly). Control plain (L1Map::iter()) inlines the B-tree
  next with its unwrap_failed paths. Why node 115 keeps that call out of line is not established.

0x36740c0 near miss
-------------------
With the same row, Vec and device choices the loop matches; what is left is the window block: node
115 materializes a separate zero for the second infinity test and places the multiply block after it,
ours reuses the default zero and moves the block (and the domain of one 16-byte row copy differs).
Iterator::partition (window outside or inside the predicate) stays out of line in this probe and
is_infinite tests become selects (scratch, not logged). Next step: the window helper shape, or
cgusim (research/work-items/RE-012-node115-tcp-write-polls) for the B-tree next placement.

Relocations of the registered window (records.json, each checked by compare.py): the large_next
stand-in -> 0x37c3960; .LCPI 10.0 -> 0x4593e8 (bytes equal); GOT slots of duration_from_seconds,
overflowing_add_signed, add_days, grow_one (x2), _rjem_sdallocx (x2); NaiveDateTime::MAX data -> 0x4679d0
(12 bytes equal, three loads); _Unwind_Resume@plt (x2).

Not claimed: original names or source text, the crate of the grow_one instance, the reason for the
out-of-line B-tree next, 0x36740c0, and the callers 0x422d420 / 0x366ebe0. No gate changes.

Reproduction (repository root, Rust 1.95.0, cached crates):
    bash research/work-items/RE-001-node115-median-rate-bucket-run/build.sh DEPS
    WRITE=1 DEPS=DEPS bash research/work-items/RE-001-node115-p06-vote-split/build.sh OUT
    CONTROL=plain|kept-first|ref-rows or NOUP=1 with the same command for the controls
