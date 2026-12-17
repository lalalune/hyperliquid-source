# RE-008 #3926: physical execution-map projection

Component: consensus. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base inspected: `1adeb7f9141e8f00ffc700769619bc631a1c700f`.
Independent MIT Rust recovery; selected static observations and explicit fixture
premises, not native execution or full identity. No gate changes requested.

## Missing boundary and overlap

The existing `RE-008-node115-execution-order` packet establishes logical key/value
comparisons and retains the complete comparator instructions, but its API requires
already ordered `Entry` slices. `RE-008-node115-history-nested-key-projection`
materializes a different, key-only tree (keys at +8). Neither supplies this map's
physical sequence. The history selection, owner-word and owner-key-difference
packets address other producer fields. The consensus implementation registry
includes `src/node115-execution-order`; only this owned crate and this new packet
are changed. The seed catalogue has no inferred address seeds; the question
catalogue supplies no execution-order/history item. Its ownership snapshot is
explicitly stale. No registries or prior packets were modified.

## Observations

Coordinates below are original ELF VAs. `check.py` authenticates the full ELF,
parses actual FDEs and decodes from their starts. `observations.json` records 57
selected original instruction bytes, full function hashes, and every call in the
three inspected FDEs:

| Function extent (exclusive end) | Bytes | Relation |
| --- | ---: | --- |
| 0x2e35350..0x2e354ea | 410 | constructs the two map iterators |
| 0x26c1f40..0x26c2634 | 1780 | compares map entries in visitation order |
| 0x26a7880..0x26a79d4 | 340 | row comparator calls map comparison at 0x26a78af |

The descriptor's first word selects the tree only for `0x8000000000000000`.
Otherwise +0/+8/+0x10/+0x18 hold capacity, allocation pointer, head and length.
The nonempty flat branch subtracts capacity from head at most once and constructs
two spans using a shift of five. In `0x26c1fc1..0x26c2055`, the iterator consumes
the first span, switches to the wrapped span when exhausted, and advances the
selected pointer by +0x20. The value address is row+0x18; the key address is the
row itself. The symmetric right-hand branch is `0x26c2205..0x26c22a4`.
Thus this map projection is **forward**, unlike the outer histories' backward
selection. Empty flat inputs bypass head arithmetic. Bytes 20..24 are padding.

The tree branch reads length at +0x13e, descends the first child at +0x140,
climbs parent pointers at +0 with parent edge at +0x13c, and selects the following
child at +0x148+8*slot. The sequence includes internal separators. At
0x26c21dc the key address is node+0x60+20*slot; at 0x26c21e1..0x26c21f4 the
value comes from node+8+8*slot. The corresponding right-hand calculations appear
at 0x26c2442..0x26c2466. These are separate arrays, not 32-byte interleaved rows.
The remaining count decrements for each returned tree entry.

0x26c2470 calls `memcmp` for exactly 20 key bytes. Its GOT slot 0x64dfb50 has
R_X86_64_GLOB_DAT symbol `memcmp`; equal keys reach the unsigned u64 comparison
at 0x26c1fa5. The four failure-path calls resolve through slot 0x64df830,
R_X86_64_RELATIVE addend 0x1680c10; their bodies are outside this recovery.
The enclosing row comparator calls the key iterator 0x2387b20 only after equal
words/maps. Its register-indirect memcmp binding is covered by the unchanged
prior packet verifier, replayed here. No call operand is normalized or masked.

## Implementation and assumptions

`src/node115-execution-order/physical_map.rs` supplies `map_ring_entries` and
`map_tree_entries`, returning the existing `Entry` type for `compare_64`.
The APIs never dereference native pointers: tree addresses are fixture IDs in a
borrowed byte map, and ring capacity is the provided slice length. No sorting,
deduplication, protocol names, source transplantation or new dependency is added.

Valid nonempty ring fixtures have length <= capacity and head < 2*capacity.
Valid tree fixtures have a parentless root, consistent parent/edge links,
distinct reachable nodes, uniform supplied height and matching declared count.
The 11-entry node bound is the representable array capacity implied by the value
array ending at +0x60 and key array ending at +0x13c. We admit nonempty nodes
with 1..11 entries, without claiming native minimum occupancy or insertion rules.
These are safe fixture preconditions. Rejections for malformed/truncated nodes,
missing IDs, cycles, duplicate children or count mismatches are safety policy,
not claims about native invalid-pointer behavior. Empty count ignores root/height.

## Reproduce and controls

From the repository root on the authorized Linux x86-64 checkout:

```sh
make doctor verify > work/worker10-doctor-verify.log 2>&1
make reproduce > work/worker10-reproduce.log 2>&1
bash research/work-items/RE-008-i3926-consensus-rebuild-map-projection/replay.sh
```

Python 3 with Capstone 5.0.7 and the repository ELF/FDE parser are required.
Rust is pinned to 1.95.0; Cargo.lock and manifest are unchanged, with no external
dependencies. The replay uses offline locked builds and at most two build jobs.
`offline.log` retains the exact focused verification output. `tools.txt` records
versions and baseline-check outcomes; `SHA256SUMS` binds authored source inputs.
No captured node/visor execution, emulation, networking, signing, or datasets.

The static checker rejects 57 individual instruction-byte corruptions with the
whole-file hash deliberately bypassed for each control. These are instruction
pin controls, not execution-based semantic proofs. The prior verifier additionally
checks eight windows and rejects 26 controls. Rust tests cover every head in both
single-wrap ranges, every length, capacities 1..12; tree heights 0..3 and widths
1..3; all eleven leaf slots; internal separators; unsigned high values; all twenty
key bytes; padding; duplicates; empty descriptors; malformed parents/edges/counts;
missing/truncated nodes; and a deliberately unsorted tree control that distinguishes
visitation from sorting. Equivalent physical tree and ring projections compare
equal through the existing row comparator; changing values or keys changes order.

## Results and remaining gaps

Debug/release tests and Clippy with warnings denied pass. `make doctor verify`
and `make reproduce` pass. Full suite/catalogue are coordinator-owned and not
claimed here. The raw observation spans total 2530 bytes across three FDEs; this
is an inspection scope, **not** a matched-code denominator. No compiler-byte,
normalized-byte, native allocation, panic behavior, process-pointer layout ABI,
concurrency, or whole-ELF equivalence claim is made. The fixture projection reads
all entries up front, whereas native comparison can short-circuit. Malformed
fixture rejection therefore does not model native read timing.

Next question: join the recovered physical map sequence to the 56-byte producer
at 0x4dff980, establishing which map descriptor it emits and its ownership before
claiming complete 64-byte history-row construction.

Freshness limitation: the initial `git pull --ff-only origin main` failed with
`fatal: fetch-pack: invalid index-pack output`. Two subsequent `timeout 30 git fetch origin main`
attempts each exited 124 without output, including the pre-commit retry. The checkout was subsequently observed at
`8409173c6cb66551396240d752e8c47772b1df9b`. A diff from the initial base found
no changes in the execution-order crate, RE-008 packets, component registry, or
seed/question catalogues. Both observed revisions were checked for overlap.
This does not certify remote-tip freshness: coordinator should compare against
latest main before integrating. Final `make verify` and `git diff --check` passed.
