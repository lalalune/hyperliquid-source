# RE-010 #3919 · Do both JSON AbstractionKind switches reproduce every table cell?

**Yes.** For Linux x86-64 node #115, two fresh builds of the existing Rust
visitor reproduce **40/40 signed offsets, 160/160 bytes** at two unique
`.rodata` placements. The consumer LEAs agree with both placements.
The data comparison masks zero bytes.

- Component `exchange`, static observation. The name AbstractionKind and
  the JSON specialization follow the registered Rust model.
- Target `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source and evidence base `c46f43fc0e5afb0a7209083e0039c82aabd73194`.
  The local main snapshot `ed300395993bbb18887bea786d1f6ae8c5af5028`
  has the same two code targets and no overlap in its changed data shards.
  This packet adds no registrations, gates or code coverage.

## Before and after

The [codec study](../RE-015-abstraction-kind-codec-115/README.md)
decoded the target arms. The [placement pass](../RE-010-i3919-exchange-remaining-relocations/rebuild.py)
found tables whose entries land on valid instructions and placed the
consumer operands. Both 319-byte consumers already have exact placed
windows in [fp-exchange](../../byte-windows/fp-exchange.json).
The [data inventory](../RE-010-i3919-exchange-data-inventory/data-inventory.tsv)
lists both JSON tables as open. The [decoder registry](../../data-windows/fp-exchange-decoder-switch.json)
includes the related MessagePack switches. No registered data interval
overlaps these two JSON tables, their four constants or their two arrays
on this base. The verifier checks all 300 historical data shards one at a time.
The recorded overlap count refers to this commit. The current checkout may
register either table with this packet's exact address, size, evidence, source
slice and hashes. Other overlaps or duplicate registrations fail.

This comparison tests the **exact order of the compiler labels**, including
the 15 repeated reject slots per table. Swapping two different destinations
preserves every instruction boundary while changing the dispatch.

## Reproduce

Run from the repository root on Linux x86-64 with rustc 1.95.0
(59807616e, LLVM 22.1.2), Python 3.14.10 and GNU objdump 2.47 as tested.
The [script](replay.sh) compiles the dependency-free [Rust source](../../../src/node115-first-party-byte-census/src/lib.rs)
twice, sequentially, in one codegen unit per build. It uses no Cargo
resolution or final link. The overlap check reads Git objects from the source
base above with lazy fetching disabled. Only scratch files in `work/i3919-pair-b/`
are written during replay. No captured binary or probe runs.

```sh
set -eu
p=research/work-items/RE-010-node115-i3919-pair-b
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/replay.sh"
```

## Evidence

Change types: non-ui

Test results: [Offline validation](validation.log) records the target
hash, versions, exact build flags, identical object hashes, byte replay
and control results on the source base above. The coordinator owns the
repository-wide checks.

Proof of change: [verify.py](verify.py) regenerates [tables.bin](tables.bin)
from compiler relocations in the order below. [records.json](records.json)
retains the unlinked function, section inputs, signed addends, resolved
references, raw and rebuilt tables, frame records, hashes and denominators.
Relocation rows give field offset followed by kind, symbol index and addend.
All addresses are unrebased ELF VAs. Ends are exclusive. The table VAs
also equal their file offsets.

| Consumer | FDE | LEA | Table | File in tables.bin | Direct incoming E8 sites |
| --- | --- | --- | --- | --- | --- |
| 0x23c6720..0x23c685f | 0xd072dc | 0x23c6731 | 0x5ec2d0 | 0..80 | 0x1debabf, 0x1e22089 |
| 0x3bdd5e0..0x3bdd71f | 0xe4e3c0 | 0x3bdd5f1 | 0x7b3134 | 80..160 | 0x3f7f8cf, 0x3fbb239 |

Runtime logs: [validation.log](validation.log) covers the two complete
objects and the [four caller witnesses](../RE-001-node115-abstraction-call-arguments/records.json).
Caller records give start, FDE address, call site and raw bytes. The verifier
parses the header, CIE and FDE, decodes from each caller start with
`objdump -dw -Mintel` and resolves the direct call. This is a bounded
xref check. The indirect jumps inside the visitors are table dispatches.

## Implementation and comparison

The object has one 319-byte STT_FUNC and an 80-byte zero input section
with 20 R_X86_64_PC32 entries targeting its text section. For consumer
start S, table base T and cell offset i, the linked word is
`S + addend - (T + i)`. The reader sign-extends the word and adds T.
Searching all four-byte-aligned starts in `.rodata` for these 20 words
gives one hit per S before the verifier reads either LEA displacement.
The two LEAs are `488d3d985b22fe` and `488d3d3c5bbdfc`. Each is followed
by `48630c8f4801f9ffe1` (indexed load, add, jump).

Subtracting 3 from the byte length and unsigned-comparing to 19 selects
lengths 3 through 22. Lengths 3, 4, 5, 13 and 22 route to offsets
`+0x21, +0xbd, +0x43, +0xd6, +0x62` respectively. Every other in-range
length reaches `+0x111`, also the out-of-range branch destination.

Supporting checks use **observed** addresses. Both readers reference the
same four 16-byte compiler constants at 0x450bb0, 0x4549e0, 0x450870
and 0x453790 (64/64 bytes). The two error-name arrays at 0x642f400 and
0x6476120 match 224/224 on-disk bytes, including zero pointer slots.
Each compiler R_X86_64_64 referent agrees by content and length with its
target R_X86_64_RELATIVE addend (14/14). This does not predict the
linker's choice among identical names. The two 28-byte FDEs match after
placing the CIE back-reference and initial PC. Their shared 24-byte CIE
at 0xca6ed8 agrees directly (`zR`, no LSDA).

The unplaced function matches its archived prior candidate and agrees
with each target on 292/319 bytes. Binding six four-byte PC32 data
fields gives 315/315 outside the remaining PLT32 operand at +0x12b.
The call targets are 0x2cf1360 and 0x45a8fe0. The Rust boxed error
and unknown-variant helper are stand-ins. Helper identity remains open.

## Results and limitations

All 1,280 single-bit mutations, 170 distinct-destination swaps, four
one-cell base shifts, two truncations and one cross-copy substitution
fail. Four equal-length name-pointer swaps also fail despite preserving
the on-disk length words. No table, data or frame masks were used.
Only the two selected switches have independent placement results.
No whole-link, behavior or component identity claim follows.

The next question is whether both cold call targets reproduce the
same unknown-variant error construction with the seven-name array.
