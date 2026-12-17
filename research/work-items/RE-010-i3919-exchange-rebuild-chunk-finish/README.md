# RE-010 #3919: funding collector chunk completion

- Component: exchange; shared std/alloc linked-list machinery, not a newly
  discovered first-party algorithm.
- Target: Linux x86-64 hl-node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Reference: coordinator snapshot `28db14324bba70fec04fd2692ad2adbec7958044`.
- Claim: independently authored MIT Rust recovery of one complete function's
  owning container operation, with a complete emitted-body comparison.
  **246 target bytes versus 240 compiled bytes: not identity.** No gate changes.

## Missing proof and ownership

The funding split bridge calls `0x35c3610` after its serial folder returns.
The existing catalogue record `node115-i3929-hse-35c3610` is an unmatched
same-extent published-crate candidate. Its exact focused record is retained in
`prior-window.json` for overlap context; replay does not depend on that changing
catalogue or its historical source object. README/address searches found the
serial-folder packet as caller context, but no owning Rust recovery of this
completion boundary. The seed catalogue for this digest contained no inferred
seeds. Existing collector destruction, serial folder and worker 20's prior
split-bridge commit `522df774dd8f353119b339c113c3d7dc86aa39fe` are not repeated
or restored. This new packet owns only the called completion function.

The new result supplies a real `LinkedList<Vec<Row>>` ownership transition:
empty folders release reserved outer storage and produce no chunks; nonempty
folders move the vector intact into one allocated chunk. In particular, list
length counts chunks, not users, and vector capacity does not determine whether
a chunk is created. No new top-level crate or production source edit is needed.

## Original observations

Coordinates are original ELF VAs, mapped through PT_LOAD in replay. Actual
`.eh_frame` FDEs delimit `0x35c3610..0x35c3706` (246 bytes) and the caller
`0x3ebf5a0..0x3ebf866` (710 bytes). Direct xref `0x3ebf640 -> 0x35c3610` binds
this std/alloc helper to funding. Only the former body is recovered/compared;
this is not a claim to all callers or unique ownership by exchange.

`observations.tsv` retains the 61 instructions of the complete selected body;
`target.hex` is its unmodified bytes. `report.json` records all four explicit
branch edges and all eight call sites. No body byte is left undecoded.

Observed normal paths:

- Input is an owned 24-byte vector header, length at +16. Zero length returns
  three zero words. If capacity at +0 is nonzero, release receives the pointer
  at +8, `capacity * 104` bytes and zero flags. No initialized rows exist there.
- Nonzero length requests 40 bytes, tests the returned pointer, transfers all
  three vector words into node +0..24, and clears next/previous links at +24/+32.
  Output head and tail both point to that node; output chunk count is one.
  The moved vector's pointer, capacity and length are preserved.
- Null allocation selects the allocation-error helper with alignment 8 and
  size 40. The exceptional suffix calls node cleanup, list cleanup and unwind
  resume, with two cleanup-panic landing pads. These are retained, not omitted
  to make the comparison look equal.

Binding observations from actual ELF relocations:

| Role | Target |
| --- | --- |
| Allocate node | GOT `0x64df480`, relative relocation to `0x6355830` |
| Release empty outer storage | GOT `0x64df4a0` -> `0x635de30` |
| Allocation failure | GOT `0x64df490` -> `0x141e251` |
| Node/list cleanup | direct `0x4533d50` / `0x4591e30` |
| Resume unwind | direct `0x63f0a50` |
| Cleanup panic | GOT `0x64df4c0` -> `0x1680cab`, twice |

Names are inferred roles; nominal original Rust types are not recovered.
There are no vtable or literal data references inside this selected body.

## Independent implementation and comparison

`recovery.rs` uses ordinary Rust `LinkedList::new`, `Vec::is_empty`, `push_back`
and ownership-based destruction. It contains no assembly, transplanted bytes,
or generated source. `Row` is a 104-byte owning carrier with a 72-byte record
vector at +24; remaining summary words are opaque here. The helper neither
interprets those words nor computes funding payments. The external one-argument
allocation and three-argument release adapters reproduce the observed call
shape; allocator implementation/identity remains external. The fixture's libc
malloc/free adapter is suitable for these at-most-8-aligned types, not a claimed
general allocator recovery or production integration.

Two sequential Rust 1.95.0 object builds reproduce the complete 240-byte
`.text.funding_finish`. `compiler.hex` retains it without modification, and
`report.json` retains every relocation including named local cleanup sections.
No masks, padding, truncation or aligned-byte credit are used. The candidate
contains a six-byte allocation-shim call absent from the target and lacks the
target's two six-byte cleanup-panic calls; their net extent difference is six
bytes. Relocation operands and affected branch displacements also differ.
The Rust cleanup functions are present but not compared with their target
callees. This is a complete source candidate, not closed helper identity.

## Replay and controls

From repository root, with no arguments or network:

```sh
python3 research/work-items/RE-010-i3919-exchange-rebuild-chunk-finish/replay.py
rustfmt --edition 2021 --check research/work-items/RE-010-i3919-exchange-rebuild-chunk-finish/{recovery,check}.rs
make doctor verify > work/w20-chunk-final-doctor-verify.log 2>&1
```

Python, pyelftools, Capstone, rustc and rustfmt are required; versions are in
`tools.txt`. Replay writes temporary outputs under ignored `work/`. Optional
`--record` regenerates retained inspection/comparison outputs while running the
same controls; ordinary replay requires exact retained outputs and manifests.
All compilation is sequential. Only independently compiled fixtures execute;
the artifact is read statically, never executed or emulated.

135 cases at each of optimization levels 0 and 3 cross row lengths 0/1/2/7/31,
spare outer capacity 0/1/9, record lengths 0/1/3 and spare inner capacity 0/1/5.
They check empty-versus-reserved storage, exact allocation count/size, full
pointer/capacity/length transfer, original user/summary/record payloads, null
node links, and inner-before-outer-before-node destruction with actual releases.
Two additional owned-source processes force a null 40-byte allocation and must
abort with the allocation-error diagnostic; core files are disabled. This
validates the candidate's failure boundary, not target panic/unwind execution.

19 instruction corruptions bypass the outer digest before the semantic fact
checker rejects them. Five changed binding records fail the separately pinned
call-binding comparison. Four compiled source mutants must fail fixtures:
retain empty vectors, discard nonempty vectors, shrink away spare capacity, and
leak empty reserved storage. No control is disabled for path-isolated replay.

## Results and remaining gaps

`offline.log` and `validation.txt` record final checks, including no-argument
replay from two distinct absolute repository roots with only this packet and the
necessary authenticated target input. Full suite/catalogue remain coordinator
owned. No inventory or literal analysis changed, so `make reproduce` does not
apply. Baseline `make doctor verify` passed; optional missing analysis tools do
not prevent the selected static workflow. No previous evidence was edited.

The full node, full funding pipeline, native allocator internals, exact unwind
metadata, node/list cleanup callees and binary identity remain open. The safe
Rust API consumes valid owned vectors; malformed native pointer/capacity headers
are outside its contract and are not passed to unsafe fixtures. Next compare
the two cleanup callees and recover the original allocation-shim/unwind build
conditions without removing the complete-body mismatch or its controls.
