# RE-001 / #11362 / #3929: logical-shift dispatch bindings

Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Worker 17; component allocation EVM. Independently authored MIT Rust and Python.
Snapshot revision and installed tool versions are in `environment.json`.
Only this new packet changes; no registry, shared source or acceptance gate edits.

## Bounded result

Two concrete instruction-table bindings are closed against target data:

| Opcode | R_X86_64_RELATIVE slot | Complete handler FDE | Exclusive end |
| --- | --- | --- | --- |
| `0x1b` | `0x649ef78` | `0x546b7e0` | `0x546b915` |
| `0x1c` | `0x649ef80` | `0x546b920` | `0x546ba4e` |

All addresses are ELF VAs. Neither handler has an exact ELF symbol label;
neither overlaps a window in the root registry or its shards at this snapshot.
Focused seed-address and existing README searches found neither address. This
is an absence observation for this snapshot, not a claim about every queued
worker result or the historical owner ledger. The prior worker signed-comparison,
Nibbles and BookOrderKey targets are excluded.

The observed owner is the concrete 256-slot table at `0x649eea0`. Constructor
FDE `0x4f00f10..0x4f012ef` copies its 0x800 bytes to `rsp+0x38` at
`0x4f00fe2..0x4f00ff9`, through a dynamic relocation naming `memcpy`.
Replay decodes from the actual constructor FDE start to establish the copy
instruction boundary. Each selected slot is `base + opcode*8`, has zero backing
file bytes and obtains its handler address through a relative relocation.
This establishes these two entries, not every table producer or runtime use.

Three focused existing ADD/AND/JUMP registry records are retained as independent
anchors. Replay verifies their complete target digests, FDE ends and table slots.
Their named REVM instruction implementations, together with the new handlers'
complete arithmetic semantics and opcode coordinates, support the inference
`revm_interpreter::instructions::bitwise::{shl,shr}`. The defining dependency,
exact generic host type/version, original symbols and instantiating crate are
not proved solely by this inference. No caller-only attribution is used.

## Established local semantics

Both functions receive an object in RDI and return a status in AL. Only AL is
asserted; upper RAX bits on error are unspecified here.

1. Read byte `+0x1a9`. If below 5, return 43 without reading the stack count.
2. Read count at `+0x30`. If below two, return 44 without reading the stack pointer.
3. Decrement count, load the pointer at `+0x28`, and interpret each stack element
   as four little-endian u64 limbs. The old top is the shift amount; its
   predecessor is the value and result destination.
4. If any upper amount limb is nonzero, or its low limb is at least 256, store
   four zero limbs in the predecessor. Otherwise perform logical 256-bit left
   or right shift, respectively. The left result is reduced modulo 2^256.
5. Preserve the old top, all other stack slots and object fields; return zero.

`target.asm` retains every instruction of both 309/302-byte FDEs. Full decode,
internal branch destinations, three return paths, error constants, gate order,
absence of calls and absence of RIP-relative data are checked. Raw FDE/CIE
records, body bytes/digests, relocation entries, anchors and parser hashes are
in `inputs.json`. No next-start estimate substitutes for the FDE ranges.

The arithmetic uses two 128-bit halves assembled from scalar shifts, SHLD/SHRD
and conditional moves. For shifts below 128, cross-half carry uses `128-n`;
for shifts at least 128, the opposite half uses `n-128`. The wrapped 32-bit
intermediate checks discard invalid contributions. `target_equations` records
these scalar equations and checks them against arbitrary-precision integers.
It evaluates mathematical expressions, not target instructions or an emulator.
No captured binary was executed.

## Independent Rust and comparison

`handlers.rs` implements both complete local handlers with explicit object
layout and two-u128 arithmetic. `driver.rs` asserts the three field offsets.
Only installed std/core are used; no Cargo graph or external source is invented.
The pointer contract requires a valid object and, on the success path, a valid
stack with the declared count. Input validation beyond the observed early exits
is not added. Allocation, interpreter scheduling, gas accounting and caller
closure remain outside these local functions.

Replay builds twice with rustc 1.95.0, edition 2021, `-O -C panic=abort
--crate-type=lib --emit=obj`. Objects must be identical. Complete function
symbols are compared to complete target FDE bodies; candidate functions contain
no relocation/helper references. No normalization, byte patch, truncation,
padding, transplanted instructions or inline assembly is used.

**Both candidates remain extent mismatches:** left 256 versus target 309 bytes;
right 283 versus target 302 bytes. `results.json` preserves full candidate hex,
both body hashes and differing aligned offsets. These are actual comparisons,
not byte-equivalence or compiler-provenance claims. No numerical credit requested.

The offline Rust driver checks 10,880 state cases plus four separate revision-4
null-pointer early exits. It checks all exposed object fields, count, pointer,
all four stack slots and canaries. Cases cover every byte revision, depths 0..3,
every shift 0..257, high nonzero amount limbs, zero/all-ones/single-bit values,
and deterministic random values. Padding outside exposed fields is not asserted.
The independent scalar equations pass 8,384 value/amount/direction cases.

802 individual focused-byte corruptions, record truncations and six relocation
mutations must fail. Four freshly compiled mutants must differ from the oracle:
revision threshold, shift threshold, count update and swapped direction. The
original source then remains unchanged. These controls test evidence predicates
and our Rust implementation; they are not runtime differential target tests.

## Reproduce and verification

From repository root with the authenticated target, installed rustc 1.95,
Python, Capstone and pyelftools:

```sh
python3 -B research/work-items/RE-001-i11362-w15n17-shift-dispatch/replay.py
python3 -B research/work-items/RE-001-i11362-w15n17-shift-dispatch/path-check.py
(cd research/work-items/RE-001-i11362-w15n17-shift-dispatch && sha256sum -c MANIFEST.sha256)
```

The default replay requires no arguments. Optional `--record` writes observations
and results during authoring. Temporary Rust builds are removed automatically.
Path checking copies only the replay's packet inputs, target and two pinned
parsers into two different absolute roots under a temporary packet directory.
Both replays pass and Python independently checks input/copy hashes and packet
file stability. No Git history, mutable full-registry digest or machine-specific
Cargo path is a permanent proof dependency.

- `make doctor`: passed, analysis ready; exact rebuild readiness remains false.
- `make verify`: **failed before and after**, existing packet digest mismatch
  for `../../../src/node115-base/src/l1_map.rs`; full output in `verify.log`.
  No existing evidence or checks were changed to bypass this failure.
- `make reproduce`: passed for both retained inventories; `reproduce.log`.
- No-argument focused replay and both isolated path replays: passed; logs retained.
- Manifest and `git diff --check`: checked before commit.
- Full unsharded tests and hosted CI were not run; this packet changes no tooling
  or shared implementation. No whole-node or full-component equivalence claim.

`development-failure.txt` preserves authoring failures: a 27-byte constructor
slice ended mid-instruction (corrected to the observed four-instruction 23-byte
slice); a deliberately wrong revision mutant entered the success path with a
null pointer (mutant fixtures now use valid storage there, while the correct
handler's null-pointer cases remain separately required); path checking initially
copied its own actively changing log (isolated copies now contain only required
replay inputs). No target comparison failure was converted into a success.

Remaining gaps: matching compiler/type configuration, original ABI type identity,
table consumers and instantiation ownership, and integration with the interpreter.
Next bounded question: recover why the target computes both half-shift candidates
before selecting them, then compare a complete independently compiled function
without losing the established revision and stack contracts. Full #11362/#3929
acceptance remains open.
