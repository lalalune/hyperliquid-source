# RE-001 #11355 / #3929: SpotInfo-labelled copy literal bounds

Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Worker 1. New MIT static evidence and replay only. Exact baseline commit is in
`inputs.json`; it is the supplied coordinator/w13 snapshot. Research allocation
is RE-001, historically assets; the historical SpotInfo label is not an
independently established concrete owner.

## Question and result

The retired `0x3c43780` / `0x2925e40` pair has two false data objections:
`tokens` and `SideMap` agree over their complete supplied lengths. The old
64-byte comparator first differs **immediately after** each supplied slice.
This is a new bounded instruction-flow and object-boundary validation of this
pair, not a recovery or a new registration. The existing `node115-dcopy-3c43780`
record already distinguishes differing callees; its classification is unchanged.

Inspected the retirement pair/verdict records, current registry, wave3 source
packet, exact-copy comparator, and work-item Markdown address hits before
selecting this target. The existing risk-question JSON packet mentions SideMap
at the same pooled address for another function; it does not audit this pair.
No previous worker-1 target, reserved address, or existing evidence was edited.

## Observations

All addresses are link-time ELF virtual addresses. The full unwind extents are
`[0x3c43780,0x3c438c5)` and `[0x2925e40,0x2925f85)`. Each completely decodes,
ends in `ret`, and has the same internal branches to instruction starts. There
are no indirect calls/jumps in either root. FDE membership alone is not a
whole-program proof that no other entry or split cold body exists.

Every external root destination is retained in `observations.json`:

| Operand field | Target / reference destination | Finding |
| --- | --- | --- |
| +0x34 | 0x3d4f6d0 / 0x25e7670 | Both 713-byte callees; closure unresolved here |
| +0x66 | 0x3d50270 / 0x25e7940 | Both 713-byte callees; closure unresolved here |
| +0x7f | 0x7bbf77 / 0x5feda3 | Equal 6-byte `tokens` slice |
| +0x8c | 0x41c6110 / 0x25e8750 | Full callee extents 1270 / 1184: reject exact copy |
| +0x99 | 0x7db945 / 0x5ea8db | Equal 7-byte `SideMap` slice |
| +0xae | 0x41a5600 / 0x2271760 | Both 356-byte callees; closure unresolved here |
| +0xc8 | 0x7b99a2 / 0x5fea65 | Equal 11-byte `deploy_time` slice |
| +0xd5 | 0x41c6110 / 0x25e8750 | Same unequal-extent pair as +0x8c |
| +0xe6 | 0x459f78 / 0x459f78 | Identical 4-byte `Time` slice |
| +0xfb | 0x41a0380 / 0x226f130 | Both 172-byte callees; closure unresolved here |

The replay validates pointer LEA, immediate length and intervening register
setup through each call. `rsi/edx` carry the two field-name slices; `rdx/ecx`
carry the two type-name slices. The established objects are those arguments,
not neighboring string-pool text. All four complete slices and both roots lack
ELF relocation overlays. No GOT, vtable or jump-table root destination is
present. No heuristic nearest-reference extent or recursive-depth success is
used. Full direct-callee bodies are decoded and hashed; their full extents,
not truncated prefixes, establish the decisive mismatch.

The original checker is rerun at the four data sites in `old-focused.log`.
Its first-word comparisons include the adjacent `To` versus `st` after
`tokens`, and `c` versus `b` after `SideMap`. The raw 64-byte inputs are retained
in `observations.json`. Reading all 64 bytes explains the old error; it does
not establish the bounds of a Rust string argument.

## Implementation and comparison

No new Rust implementation or native function recovery is claimed. A precise
325-byte slice from the existing MIT wave3 `bodies.bin` is SHA-256 checked using
the frozen retired record. Only its ten four-byte external operand fields are
masked. The remaining complete root bytes agree between that compiled source
slice and both target bodies. Raw equality is false. Internal branches and all
non-PC-relative immediates remain unmasked. Source-body byte comparison is not
proof of ABI, owner, callees, or whole-ELF identity.

The new replay enumerates every root destination; it does not claim complete
transitive helper closure. Four equal-length callee pairs remain unresolved
here (the registry's older recursive classification is retained only as
context). The unequal full callee extents independently suffice to reject
exact-copy admissibility. No unverified window is promoted and no numerical
credit, shared registry or milestone gate is changed.

## Replay and controls

From repository root, with the authenticated artifact materialized:

```sh
python3 research/work-items/RE-001-i11355-w13n1-spotinfo-literals/replay.py
(cd research/work-items/RE-001-i11355-w13n1-spotinfo-literals && sha256sum -c MANIFEST.sha256)
make doctor verify
make reproduce
git diff --check
```

The no-argument replay uses only the target, this packet, two digest-pinned MIT
repository ELF/FDE readers and the precise licensed compiled source slice.
It needs Capstone; tool versions are in `versions.txt`. It rejects Python `-O`.
No historical Git object or mutable registry is required. `--record` is solely
the explicit observation-generation option; normal replay compares against the
saved observations rather than silently regenerating them.

Controls check every byte within each literal, the byte immediately outside
each slice, first/final root bytes, incomplete instruction decoding, invalid
read lengths, unmapped reads and section-crossing reads. Every supplied slice
must agree; every unchanged normalized root must agree; unequal callee extents
must preserve rejection. The replay verifies instruction setup and matching
local branch targets before accepting those positive controls.

## Verification and limits

Initial `make doctor verify` passed. Doctor reports analysis ready but exact
rebuild not ready; Ghidra and rustc 1.94.1 are absent, rustc 1.95.0 is available.
`make reproduce` passed; raw output is in `reproduce.log`. Full unsharded tests
are intentionally not run under the worker assignment. Focused replay replaces
no coordinator shard and makes no runtime claim.

This is static admissibility evidence, not target execution, behavioral
inequivalence, a new Rust build, proof of concrete ownership or a recovered
complete native function. The bound refers to each supplied slice; behavior
of a callee outside its expected slice contract is not proved. Next: recover
and compare the complete `0x41c6110` / `0x25e8750` writer implementations and
their helper/data closure before considering stronger equivalence claims.

The no-argument replay also passed in two isolated absolute roots of different
lengths under the assigned checkout's ignored `work/`, with only this packet,
the target, the two parser files and the compiled source file copied/linked in.
`isolation.log` preserves both paths and their identical output hash. No
repository registry, old packet script or historical Git object was available
to those replays. All focused corruption and boundary controls passed.

`make catalogue-check` failed on the existing stale
`research/catalogue/byte-coverage.json` (raw `catalogue-check.log`). The packet
makes no registry change; the shared generated catalogue was not regenerated.
This failure is retained, not counted as a pass.

For the optional historical-checker reproduction, import
`research/work-items/RE-004-node115-rule-h-retire/check.py` with importlib,
construct `Cmp()`, and invoke
`site('data', x, y, 0x3c43780, 0x3c438c5, 0x2925e40, 2)` for the four data
address pairs in the table. The new no-argument replay independently retains
and compares all corresponding raw bytes; it does not require that old module.

Final `make verify` passed (raw `verify.log`). The staged whitespace check and
packet SHA-256 manifest check passed. The final replay again passed from the
repository root after all code changes. No shared tracked file changed.
