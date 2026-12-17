# RE-008 #3928: retirement follow-up representation transitions

Staking; sole target Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `b3b10d332`. All original addresses are link-time ELF VAs, end-exclusive.
Independent MIT Rust: `src/node115-validator-unregister/retirement_transition.rs`.

## Missing implementation and overlap

The unregister call at `0x3c3e77b` reaches `0x3c36ba0..0x3c374dd`;
the changed-signer path also calls it at `0x3c3ea49`. The existing unregister
and lifecycle models implement the logical retirement writes using BTreeMaps.
They do not preserve follow-up ring/tree representation or its asymmetric
transition rules. This module implements the complete normal-return business
update of that callee: history selection, signer-set insertion, demotion,
lookup, conditional promotion, and insertion/replacement of the owner record.
It has no result-producing callbacks or opaque helper stubs.

Reviewed current main, `git log --all`, component paths, the empty reference
seed catalogue, all byte-window shards, unregister-source and lifecycle packets.
The higher-address search/removal/conversion callees already have comparison
records. `0x3cdd700` is a registration-only helper, outside this assignment.
This selected helper has no registered compiler-body comparison. The existing
history/preflight packets and pending `4c4f9482e` / `d14179e98` are preserved;
no prior source file is changed. Prior history and logical-write observations
are reused, not credited as new findings. The new contribution is the concrete
representation-aware update and its compiler/transition evidence.

The existing crate root is pinned by prior evidence. This new module is built
by path from the replay driver, without changing that root or shared registries.
It is not exported through the crate root or integrated into the node yet.

## Reproduce

From repository root, offline on Linux x86-64 with rustc 1.95.0, Python,
Capstone 5.0.7 and pyelftools:

```sh
python3 -B research/work-items/RE-008-i3928-staking-rebuild-retirement-transition/replay.py
cmp research/work-items/RE-008-i3928-staking-rebuild-retirement-transition/results.json work/worker36-retirement-transition/results.json
cmp research/work-items/RE-008-i3928-staking-rebuild-retirement-transition/original.tsv work/worker36-retirement-transition/original.tsv
CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR="$PWD/work/worker36-round8/cargo-target" cargo test --offline --locked -j 2 --manifest-path src/node115-validator-unregister/Cargo.toml
```

Replay takes no arguments and writes only ignored `work/`. It reads the full
authenticated ELF, uses existing ELF/FDE readers, decodes the selected complete
FDE, verifies both callers and internal branch boundaries, and records every
call and RIP-relative operand. Original instruction bytes are in original.tsv;
results.json contains bounds, hashes, source bytes, compiler options and actual
object relocations. No captured instructions are executed or emulated. Only
independently authored Rust tests execute. Builds run sequentially with two
codegen units; Cargo parallelism is capped at two. No new dependencies.

A relocated input tree under `work/worker36-round8/relocated-checkout` reproduced
identical results.json and original.tsv. Its first setup omitted the existing
ELF reader's two tool imports and failed with ModuleNotFoundError; copying those
unchanged dependencies fixed that fixture setup. The no-argument replay itself
required no path change. Both tested roots produced identical source bodies.

## Original observations and implementation

The complete target FDE is 2,365 bytes. Its internal branch destinations decode
on instruction boundaries; exception/allocator edges remain separate gaps.

* State +0x48 provides the last history key, or zero. Compact history uses its
  last logical row (80-byte stride), not a maximum over row values. Tree history
  follows the rightmost edge. The owned view uses VecDeque::back or
  BTreeMap::last_key_value and preserves uninterpreted history payloads.
* The set at +0x180 is updated even when the follow-up key is already present.
  The existing-member branch at `0x3c36f21` goes directly to follow-up work;
  set membership must not suppress replacement.
* At `0x3c36df1..0x3c36dfd`, the tree representation AND count strictly below
  32 selects conversion to compact storage before lookup. Consequently a
  31-entry tree demotes on replacement and on insertion; a 32-entry tree does
  neither. Conversion consumes the ordered map and preserves all rows.
* After compact lookup at `0x3c37055`, `0x3c3705a..0x3c37072` combines a missing
  result with length greater than or equal to 64. Only this conjunction selects
  promotion to a tree. A hit at length 64 stays compact; an absent insertion
  into length 63 produces a compact length 64; the next absent insertion promotes.
* Replacement stores the captured history word and the sixteen-plus-four-byte
  owner at `0x3c373a6`, `0x3c373b1`, `0x3c373bd`. New rows use the same value.
  The compact search compares the complete twenty-byte signer. Existing helper
  evidence establishes search and container operations; this packet does not
  claim new generic-helper coverage.

## Checks and raw comparison

Two optimized builds each pass three tests. The independent ordered-list oracle
checks 16,000 cases, including 3,960 physically wrapped compact inputs, lengths
0/1/2/11/30/31/32/33/62/63/64/65/80, hits/misses, existing/new set members,
complete resulting rows, untouched history and set membership. Separate tests
cover empty history, full-width u64 keys, compact last-versus-maximum behavior,
key differences at bytes 0/15/16/19, repeated updates and transition sequences.

Seventeen original instruction mutations are rejected with the whole-file hash
check deliberately bypassed. Six separately compiled source mutations fail
assertions (exit 101): inclusive demotion, late promotion, existing-member early
return, first-history selection, sixteen-byte-only comparison, and wrong owner.
Raw test output is offline.log. The existing crate's six integration tests pass.
Initial make doctor and make verify pass; final verification is in validation.txt.

The source method is **4,180 bytes versus the target's 2,365**: extent mismatch.
Both builds produce identical method bytes and relocation records. No masks,
truncation, padding, transplanted target bytes, aligned-byte score or identity
credit. results.json retains the full compiler method bytes and all relocations;
target calls and RIP data/import references are separately enumerated. The
source's owned layout, allocator and compiler helper selection differ. No
source-to-target relocation binding or helper closure is asserted.

## Assumptions, gaps and next step

Premises: stable valid owned containers, sorted unique compact keys, successful
allocation, normally returning diagnostics. Duplicate reachability, arbitrary
native pointers, corrupt-memory behavior and exact physical capacities are not
modeled. The code preserves the representation and logical state, not native
addresses, padding, allocation strategy or register ABI. Native tracing around
`0x3c36d01..0x3c36d4a`, allocation failures and unwind are not implemented.

This is a complete normal-return business-state helper with representation
transitions, not complete native-function identity. No full action/node gate
change is requested. Inventory/literal interpretation was not changed, so
make reproduce is not required. Full-suite/catalogue work is assigned to the
coordinator. Next bind this representation-aware helper into the unregister
state adapter and recover native layout/diagnostic closure for comparison.

## Resumed validation

The unfinished owned source and packet were replayed on 2026-12-17.
All original checks passed again, including the relocated-tree replay and
snapshot comparisons. `validation.txt` records the commands and a formatting
check setup failure (the packet drivers require the module staged by replay).
The inspected upstream tip `2fae3d57137a2e9d24f5df88e7591cdc8032a2ce`
has no unregister-crate changes and no registered comparison overlapping this
FDE. Its new staking map-owner and selected-weight packets cover other FDEs.
The background fetch subsequently succeeded at
`b2ebe0cd1d76501f989f9c9251794657670d54b6`; the same crate/path and registered
window overlap checks passed on that tip before commit. A redundant bounded
fetch retry timed out (exit 124), recorded without treating it as success.
