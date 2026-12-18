# RE-008 #3928: unregister representation transitions composed in Rust

Component: staking. Sole target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference: coordinator-provided `refs/remotes/coordinator/w11`; exact source
revision is in validation.txt. Static inspection only; no target execution.

## Missing implementation and ownership

The existing unregister value model uses only BTreeMaps. The prior retirement
packet implements follow-up hysteresis but explicitly leaves composition with
the unregister adapter open. This increment adds the complete normal-return
unregister operation over owned compact/tree stores: rejection without any
representation change, three removals with post-removal demotion, then the
existing retirement helper's distinct pre-lookup demotion/promotion rules.

New MIT source: `src/node115-validator-unregister/representation_unregister.rs`.
No opaque result callbacks or precomputed gate decisions. The existing
retirement module and logical model are reused unchanged by path. As with the
prior modules, the evidence-pinned crate root is untouched: this module is built
by the packet and is not yet exported through that root or integrated into the
node. No new crate, dependency, shared registry, generated file or gate change.

Overlap review: component implementation paths, seed catalogue, unregister
source/preflight/retirement packets, lifecycle std callees and foundation map
removal references. The registered `0x3ce5780` foundation comparison is credited
as prior work. The earlier worker's direct-tree-edge packet is intentionally
not redone, even though absent from this snapshot. New credit is the composed
representation-aware operation and its checks, not new function coverage.

## Reproduce

From repository root on the assigned Linux box:

```sh
python3 -B research/work-items/RE-008-i3928-staking-rebuild-unregister-transitions/replay.py
(cd research/work-items/RE-008-i3928-staking-rebuild-unregister-transitions && sha256sum -c MANIFEST.sha256)
CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR="$PWD/work/w36/cargo" cargo test --offline --locked -j 2 --manifest-path src/node115-validator-unregister/Cargo.toml
```

No required replay arguments. Python, pyelftools, Capstone 5.0.7, binutils and
rustc 1.95.0 are required. Compiler flags: edition 2021, opt-level 3,
overflow-checks yes, two codegen units. Builds are sequential. Only authored
Rust test programs execute. All temporary sources, objects and mutation logs
are written under ignored `work/w36/unregister-transitions`. Replay verifies
the full input digest, actual FDE boundaries, complete instruction decoding and
internal direct-branch destinations, and compares its results with the packet.
Input hashes and original compiler bytes/relocations are in results.json.

## Binary observations and composed contract

Coordinates are ELF virtual addresses, end-exclusive. Enclosing action FDE:
`0x3c3d480..0x3c3f412`; it also contains registration and update subtypes.
Auxiliary removal FDE: `0x3ce5780..0x3ce5a1c` (668 bytes).
Retirement FDE: `0x3c36ba0..0x3c374dd` (2,365 bytes).
original.tsv retains 19 compact instruction anchors; results.json retains full
CFG direct edges, call operands and RIP references for these three FDEs.
These are selected functions, not an all-caller census or module denominator.

* Blocking value word +0x20 is tested at `0x3c3dacd`; the blocked status at
  `0x3c3dadc` precedes removal. Missing validators likewise return before writes.
  The related key is captured before removing the validator (prior preflight
  proof, not a newly claimed observation).
* Auxiliary removal call `0x3c3df4e -> 0x3ce5780`: the tree removal call at
  `0x3ce57b9` precedes the count comparison `0x3ce57c8`. `setb` selects
  strictly fewer than 32. A tree miss can therefore still demote a small tree.
* Validator compact removal calls `0x4562050` at `0x3c3e2b9`; the common
  post-removal block `0x3c3e451..0x3c3e46e` checks tree representation and
  count <32. In particular 32->31 demotes, while 33->32 does not.
* Timestamp compact removal calls `0x4562190` at `0x3c3e5d7`; the equivalent
  common count check is `0x3c3e5e1..0x3c3e5fe`. Compact stores stay compact.
  Missing auxiliary/timestamp keys do not prevent successful unregistration.
* Retirement call `0x3c3e77b -> 0x3c36ba0` follows these removals; success
  `0x1a2` is stored at `0x3c3e788`. The reused helper captures last history,
  updates set membership, demotes follow-up trees below 32 BEFORE lookup, and
  promotes compact follow-ups only for a missing key at length >=64.

Inference: these rules compose over valid sorted unique owned containers.
The implementation's map enum is an owned view, not a native struct decoder.
Blocking storage remains untouched, even on success. No new malformed-memory
policy or assumptions about duplicate-key reachability are introduced.

## Tests and compiler comparison

Each of two builds checks 11,520 full-state transitions against the existing
independent logical unregister model plus separate representation predicates.
Inputs cover all 64 combinations of four map representations, follow-up
representation and history representation; lengths 0/1/2/30/31/32/33/63/64/65;
blocked, missing, accepted and repeated actions; missing auxiliary/timestamp
keys; existing versus absent follow-ups. There are 1,536 physically wrapped
validator inputs. Entire logical state and uninterpreted payloads are compared.
An additional test checks tail-byte key distinction, blocked-before-missing,
empty history, and no representation mutation on rejection. Compact history
uses last-row order, including last-versus-maximum distinction and u64::MAX.

Six incorrect source variants compile and fail assertions: inclusive demotion,
miss suppressing demotion, wrong blocking word, omitted timestamp removal,
owner/signer reversal, and removal before the gate. Nineteen changed original
instruction anchors are rejected by the same anchor checker with the image hash
gate bypassed. These are static pin-sensitivity controls, not target emulation.

Both builds produce identical function bytes and relocation records. The
composed method is 1,794 bytes; its native enclosing FDE contains other subtypes,
so no aligned comparison denominator is meaningful. A separately retained
same-build auxiliary-remove specialization is actually compared with its
complete 668-byte target: **2,406 versus 668 bytes, extent mismatch**. No masks,
truncation, padding, target-byte transplantation or identity credit. Both wrapper and composed-caller
relocations identify the real compiled specialization. Compiler inlining,
owned layouts, allocator and helper placement differ; recorded call-target and
RIP operands do not establish helper/data/relocation identity.

## Validation and limitations

Initial make doctor and make verify passed. Exact final checks and original
offline output are recorded in validation.txt and offline.log. Existing crate
checks cover six tests; packet checks exercise the new module. Two preliminary
replays rejected mistyped instruction pins (wrong register encodings); corrected
from full-FDE decoding before accepted runs. A development run overlapped a test
input edit and is not retained as final evidence; clean replays use frozen files.

No inventory or literal interpretation changed; make reproduce is not needed.
Full suite/catalogue belong to the coordinator. No full-node or full-function
native identity claim, no gate changes. Allocation failure, diagnostics, unwind,
exact native row layouts/capacities, backing-store byte movement, tree balancing,
outer decoding/authorization and registration/update arms remain unimplemented
here. Next recover native validator payload/layout and bind the composed calls
without the current owned-view/compiler extent differences.
