# RE-009 #3923: complete history-key collector compiler comparison

Component: abci. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `2e068446739e6ef1ffb577b2d4774b5cbfa41ed2`.
Status: complete collector instruction-stream comparison with explicit helper
boundary gaps; no linked identity, whole-component coverage or gate claim.

## New result and scope

The earlier history-prefix and linked-history packets retain 803-byte object
and 792-byte linked candidates for the 834-byte native collector. This packet
closes that whole-body comparison gap. It does not repeat the keep/inspection
threshold finding or change the existing logical API. A focused scan of the
root and shard byte-window records at the base found no registered overlapping
window. `inputs.json` retains the precise component and seed records, reuse
hashes and overlap outcome, not hashes of changing shared registries.

The complete native FDE is `[0x2376960,0x2376ca2)` (ELF virtual addresses).
Caller `0x28b45dd` is in the digest-vote handler and calls its first byte.
`comparison.json` records the containing caller FDE, every internal jump,
all eight external call operands, native slot resolutions and compiler RELA
records. `native.hex` is bounded static evidence, never linked or executed.

The candidate separates pair iteration from key projection and leaves the row
iterator's `next` available for ordinary compiler inlining. Forcing early
inlining produces an unequal extent. That compiler-shape observation is not a
claim about original source attributes. The iterator and allocator adapter are
MIT adaptations of the exact repository sources identified in `inputs.json`;
all necessary source is copied into this packet. No historical Git objects,
external Cargo packages or machine-specific Cargo paths are needed.

| Complete collector | Result |
| --- | ---: |
| Native and compiler extents | 834 / 834 bytes |
| Raw equal bytes | 804 / 834 |
| Equal outside eight four-byte compiler RELA fields | 802 / 802 |
| Equal after evaluating fields at observed native destinations | 834 / 834 |

`compiler.hex` is the untouched compiler body. Only ELF relocation fields are
excluded; branches, registers, stack offsets and constants are never masked.
Placement is an arithmetic comparison against independently checked native
call destinations, not a prediction of linker placement or a transplanted
executable. The first/repeat builds must agree in bytes and relocation records.
This is one Rust standard-library collector specialization in an ABCI call
path; it is not 834 newly authored first-party bytes.

## Observations, controls and assumptions

The input is a taken hybrid iterator over 80-byte rows: unsigned key plus nine
opaque qwords. Each successful output retains a borrowed key address, not the
opaque value or an owned key copy. Native code consumes one take attempt before
checking the first item, then copies the iterator into local storage for the
remaining loop. The compiler comparison includes empty return, initial capacity,
split-ring advance, tree calls, reserve, normal return and cleanup/unwind tail.

Tests exercise empty and exhausted inputs, every physical rotation for selected
flat lengths through 128, take boundaries including 0, 9, 10, 11 and usize::MAX,
partially consumed front/back iterators, tree lengths through 1024, unsigned
keys near u64::MAX, key-address identity and capacity. The three tests run in
both debug and optimized builds with overflow checks. They execute only Rust
reconstructions over synthetic fixtures, not captured code. Valid borrowed
container state and allocator success are assumed; invalid native pointers,
allocation failure and unwind execution are outside these tests.

Two opcode corruptions and an extended body fail the comparator. All eight
operand corruptions still pass the byte mask but fail destination validation.
A compiled early-inlining control fails whole-body equality. A compiled reverse
tree bridge demonstrates that collector bytes alone do not establish the right
helper: the forward-callee check rejects it. A compiled reverse-flat mutation
fails behavioral tests. `tests.log` retains that expected failed run.

## Call-target and identity gaps

Native calls reach tree next `0x23874c0`, reserve `0x231e050`, allocation/error/
release slots `0x64df480`, `0x64df498`, `0x64df4a0`, and unwind PLT `0x63f0a50`.
The slots resolve to `0x6355830`, `0x141e264`, `0x635de30`; the PLT uses
`0x64ee178` and the `_Unwind_Resume` import. These resolutions are rechecked
against the authenticated ELF's relocation tables.

The probe's tree call reaches a five-byte tail-jump bridge to its compiled
BTreeMap iterator. The native call goes directly to the tree body. This extra
boundary is a helper-identity gap, even though the bridge's forward-iterator
symbol is checked. `comparison.json` records the downstream source/native
extents (500 versus 532 bytes); no tree or reserve helper credit is claimed. The reserve candidate is
142 bytes, but transitive body/data/relocation identity is outside this packet.
Allocator ABI bindings are not allocator implementation equivalence. LSDA,
exception tables, panic data, transitive callees and complete ELF linkage remain
unmatched. No borrowed key may outlive its input container. A forced-inline tree-bridge
experiment increased the collector to 1,284 bytes; `exploration.json` preserves
that and the other preliminary negative measurements.

## Replay and verification

From repository root, without arguments:

```sh
python3 research/work-items/RE-009-i3923-abci-rebuild-history-collector/replay.py
```

Requires Linux x86-64, Rust 1.95.0, Python, pyelftools and Capstone. Exact versions
and compiler flags are recorded in `comparison.json`. Compilation is serial;
no downloads, target execution, emulation or networking. Replay authenticates
the manifest and complete target digest, verifies FDE/CFG/caller/relocations,
compiles twice, runs three tests per mode and all negative controls, and writes
only ignored `work/history-collector-replay/`.

`validation.log` records repository checks and replays in two isolated absolute
layouts containing only this packet and the authenticated target. Baseline
`make doctor verify` passed; full suite/catalogue remains with the coordinator.
No inventory/literal interpretation was changed, so `make reproduce` is not
required. Existing registered source files and prior evidence are untouched.

Next: remove the extra tree boundary while preserving the collector match, and
close the tree/reserve/allocator/exception dependencies under one build profile.
