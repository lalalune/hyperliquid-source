# RE-001 / #11362 / #3929: signed-comparison dispatch bindings

Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component allocation: EVM; supported defining-library inference:
`revm_interpreter::instructions::bitwise`. New independently authored code is MIT.
Base revision and tool versions are recorded in `environment.json`.

This packet closes two previously unlabeled table-to-handler bindings and
reconstructs their complete local state transitions in Rust. Neither target
start appears in the current byte-window registry (root plus all shards).
The focused owner records classify both as unknown and uncompared. The prior
worker Nibbles formatters and reserved addresses are outside this packet.
No acceptance gate, coverage total, shared source, or existing evidence changes.

## Observations

All coordinates below are ELF VAs. `inputs.json` retains exact file offsets,
full code/FDE/CIE bytes and hashes, relocation records and parser hashes.

| Opcode | Relocation slot | Concrete FDE | Exclusive end | Behavior |
| --- | --- | --- | --- | --- |
| `0x12` | `0x649ef30` | `0x546ba50` | `0x546bb3d` | signed less-than |
| `0x13` | `0x649ef38` | `0x546b6f0` | `0x546b7dd` | signed greater-than |

Both slots are `R_X86_64_RELATIVE`, with the concrete FDE start as addend.
At `0x4f00fe2`, the table-copy sequence loads `0x649eea0` as source,
`rsp+0x38` as destination, and `0x800` as length, then calls through
`0x64df508`, whose dynamic relocation names `memcpy`. Slot offsets are
`opcode * 8`. This is a concrete constructor binding, not an inference from
nearby function addresses. The existing RETURN/REVERT packet uses this same
table; the two signed-comparison bindings and reconstruction here are new.

Focused registered ADD, AND and JUMP anchors independently establish the
expected opcode coordinates and support REVM instruction-table ownership.
`anchor-subset.json` preserves only those three records; replay validates their
actual target body digests, FDE ends and table bindings. The local licensed
opcode reference also names `0x12` SLT and `0x13` SGT. This reference corroborates
names, not target dependency version. No exact vendored revision, generic host
type, instantiating crate, or original source symbol is claimed. Library ownership
is a supported inference from semantic identity and these anchors, not a label
proved by an original symbol or a caller-only rule.

Both 237-byte FDEs decode completely; every explicit branch lands on an
instruction within the same FDE. Neither calls helpers or references external
data. Each has two return instructions. The complete bodies differ only at
byte offsets 148 (`setl` versus `setg`) and 194 (`setne` versus `sete`). These
are target-to-target observations, not reconstructed-byte credit.

The object argument is in RDI. The observed stack pointer is at byte offset
`0x28`, and its element count is at `0x30`; elements are four little-endian
64-bit limbs. If the count is below two, return AL=44 without changing memory
or loading the stack pointer. Otherwise decrement the count, read the old top
and its predecessor, and replace the predecessor with a zero-extended boolean.
The old top and remaining storage stay unchanged; success returns AL=0.
Only AL is part of the reconstructed return contract; upper RAX bits on the
error path are not asserted.

For comparison, the target classifies each word as negative (-1), zero (0), or
positive (1). Different classes compare as signed bytes. Equal classes use a
four-limb SUB/SBB chain plus final borrow and nonzero reduction. The complete
branch conditions implement strict signed 256-bit ordering. `target.asm`
retains every instruction. There is no wire action parsing in this work.

## Independent implementation and actual comparison

`handlers.rs` expresses signed ordering by the high sign bit and descending
limb comparisons, rather than reproducing target instruction sequences. It
implements both whole local handlers, including count changes, stores and error
returns. The raw-pointer contract requires a valid state and, for count >= 2,
readable/writable storage of that many elements. Invalid pointers or inconsistent
counts are outside the target's established contract; no invented validation is
added. The state prefix is opaque and preserved. Stack allocation, gas accounting,
table lifetime and the interpreter loop remain outside this bounded recovery.

`replay.py` compiles with rustc 1.95.0, edition 2021, `-O -C panic=abort`, using
only std/core and no Cargo dependencies. Two object builds must match. It
compares complete compiled symbol sections with complete target FDE bodies,
without masks, truncation, padding, linking substitutions or byte transplants.
`results.json` retains source bytes, both hashes, lengths and differing aligned
offsets. SLT compiles to 155 bytes and SGT to 157 bytes, versus 237 bytes each
in the target: **both are extent mismatches, neither is byte-equivalent**.
There are no candidate function relocations/helpers. This does not establish
compiler provenance or executable integration.

The offline driver runs only newly compiled Rust. It compares every state word
and canary against a Python arbitrary-precision signed oracle. A separate static
scalar transcription of the observed sign-class and borrow dataflow is checked
against that oracle. This is not captured execution, machine-code emulation, or
runtime differential validation against the target.

Controls include zero/equal/extreme signed values, all sign combinations,
64-bit limb boundaries, fixed-seed random pairs, exact depth-two transitions,
empty/one-element stacks, and null stack pointers on both underflow paths.
Mutant comparisons using unsigned order, reversed operands and non-strict order
must be distinguished. Every byte of the focused code/unwind records is flipped
individually and rejected by the hash comparison; slots with the wrong target,
neighboring slot or relocation type are rejected. Controls do not weaken when
running the packet from another absolute path.

## Reproduce

From repository root, with the authenticated artifact and the two hash-pinned
repository parsers (`tools/fde_extents.py`, `tools/elf_index.py`):

```sh
python3 research/work-items/RE-001-i11362-w12n17-signed-dispatch/replay.py
(cd research/work-items/RE-001-i11362-w12n17-signed-dispatch && sha256sum -c MANIFEST.sha256)
```

Dependencies: Python 3.12, pyelftools 0.33, Capstone 5.0.7 and installed rustc
1.95.0. The replay has no required arguments, network access or target execution.
Optional `--write` refreshes `results.json` only. Temporary candidate builds are
created beneath this packet and automatically removed. `path-check.py` creates
two isolated temporary roots beneath this packet, copies only this packet, the
target and required parsers, and runs the no-argument replay from both roots.
It removes those temporary roots afterward. No historical Git object is needed.

## Checks and limits

- `make -j2 doctor verify`: passed; analysis ready, exact rebuild not ready.
  Ghidra is absent; none was used or claimed.
- `make -j2 reproduce`: passed for retained inventories.
- No-argument replay: see `offline.log`; 6,448 complete-state cases,
  four null-pointer underflow cases, 6,362 static-dataflow comparisons,
  585 byte corruption controls and six table corruption controls passed.
- Two isolated absolute-path runs: see `path-check.log`.
- Manifest and `git diff --check`: checked before commit.

No full node build, whole component function list, original ABI type identity,
original codegen configuration or runtime equivalence is established. No numerical
completion credit is requested. Next question: recover the target compiler/type
configuration responsible for its sign-class implementation, then compare
complete Rust outputs without losing the proven table and state contracts.
