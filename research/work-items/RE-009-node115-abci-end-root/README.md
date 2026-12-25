# RE-009 #3923 · End-of-block root selector and checkpoint publication

Both `abci` selectors match outside their compiler relocations. The pinned
input is Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree `7f21f18d2f99514a8d8d5c84635931ecb883bada`. Addresses below
are image VAs. No captured program was executed.

| Complete FDE | Direct calls into the selector | Instructions | Raw equal | Equal outside RELA |
|---|---|---:|---:|---:|
| [0x5a07ec0, 0x5a0871c) | 0x5a05fc9, 0x5a0901f | 434 | 1,920/2,140 | 1,872/1,872 |
| [0x5a08720, 0x5a08f7c) | 0x5a077e1, 0x5a6c16a | 434 | 1,920/2,140 | 1,872/1,872 |

## Observed sequence

The [Rust selector](probe/end_root.rs) starts with height from
`ctx+0x450 -> state+0x28`. The 10,000-height test bypasses the first
freeze check. Mode 2 returns before the second check. An equal freeze
selects `freeze` even on a fixed height. A checkpoint bypasses the
variable cadence division. Outside those cases the division selects
between a raw root and no root.

The raw call receives state, `ctx+0x330` and `ctx+0x20`. History insertion
through `0x5a03fa0` at `ctx+0x400` precedes checkpoint serialization.
The linked call to `0x452aab0` takes the serialized bytes, a raw digest
copy and height. Cleanup, visor publication at `0x5942b40`, and the
linked insertion through `0x5a046f0` at `ctx+0x3e0` follow in that order.
The checkpoint return occupies 128 bytes, with height at +0x38, linked
digest at +0x40 and raw digest at +0x60. An absent return writes
`0x8000000000000000` to the first word.

Every successful path outside mode 2 takes a final clock sample after
capturing the shared handle and `ctx+0x46d`. A changed date or a changed
three-hour bucket starts the [maintenance thread](../RE-009-node115-abci-maintenance-thread/README.md).
The caller detaches the handle before storing the clock at `ctx+0x460`.
The [separate-clock integration](../RE-009-node115-abci-end-root-clocks/README.md)
compares these clock effects with the offline engine. Prior
[interpreter evidence](../RE-009-i3923-eob-root-selector-emulation-115/README.md)
covers 171 synthetic scenarios.

## Reproduction

From the repository root with the pinned artifact, Linux x86-64 Rust
1.95.0, Python 3.12.3 and Capstone 5.0.7, run

```sh
p=research/work-items/RE-009-node115-abci-end-root
python3 -B "$p/record.py"
python3 -B tests/test_abci_end_root_115.py -v
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The script uses rustc directly without a Cargo graph. It builds
[up.rs](probe/up.rs) as an rlib with 16 codegen units. The static library
uses four units, ThinLTO, PIE relocation, overflow checks and saved
temporaries. [offline.log](offline.log) records tool versions, flags,
input hashes, two clean builds, controls and tests. Both independent
builds agree on the two original compiler sections in [bodies.bin](bodies.bin)
and the extracted records. With `--write`, the script regenerates those
sections, [compiled.json](compiled.json) and
[the two windows](../../byte-windows/abci-end-root.json). Temporary objects
and source controls stay under ignored `work/`.

## Operand and unwind checks

The compiler entry passes the compact and expanded layouts to distinct
instantiations. The verifier follows both entry calls before comparing
either result with #115. Nine state displacements differ by +0xb70. All
other differences between the two unplaced sections are absent. Three
direct target pairs change between selectors.

| Role | Compact | Expanded |
|---|---|---|
| Raw root | 0x548dad0 | 0x548d8c0 |
| Save | 0x5485a60 | 0x5485f80 |
| Thread spawn | 0x56141f0 | 0x56150d0 |

Each comparison covers an entire ELF `STT_FUNC` section against an indexed
FDE. Its only mask consists of 67 zero-filled four-byte RELA fields with
addend −4, comprising 23 PC32, 10 PLT32 and 34 GOTPCREL. The verifier
matches every field with a decoded operand and the earlier
[operand export](../RE-009-node115-abci-checkpoint-execution/operands.tsv).
The tests recheck the operands using the repository's independent x86
decoder. GOT and PLT bindings include the dynamic imports `pthread_detach`
and `_Unwind_Resume`. The two shared Arc drop roles are disambiguated by
the symbols reached from other users in the rlib.

Both 116-byte exception tables match without masks. All 17 call-site
ranges per table start and end on instruction boundaries. The FDEs at
`0x13a0b14` and `0x13a0bf8` have identical 228-byte records after accounting
for their CIE, code and LSDA addresses. The shared 32-byte CIE at
`0x103d604` agrees outside the personality address. The verifier resolves
those addresses separately, including `0x64efa28 -> 0x5cad7b0`.

An opcode change fails each byte comparison. Altering any of the 134
displacements passes the relocation mask and changes its destination.
Raising the cleanup threshold or reusing the first clock sample fails
the body comparison. Swapping the history calls leaves both compiler
sections byte-identical. The callee-role check rejects both swapped
references in each selector.

## Inferences and remaining gaps

Names, field types and ownership represent the observed ABI and drops.
The selector checks the low word of the freeze tag and copies its whole
slot. The cadence uses `NonZeroU64` to model the division without an
explicit zero guard. A reached zero divisor traps in the target. The
offline engine reports an error for that invalid input. The second
owned buffer and final metadata word of the saved state remain opaque.
The database's internal representation is outside the selector.

The probe leaves the raw-root, history, save, linked, visor, host and
date operations behind call boundaries. Its three formatting helpers
and payload destructor compare equal outside relocations. Its generated
spawn and I/O-error drop helpers differ in extent from #115. The
maintenance packet separately compares the spawned thread. Vtable roles
and target methods are checked, without a claim of transitive identity.
All eight literal payloads and both string references match. The
Location records retain differing source paths and coordinates, with
only the two standard-library suffixes and coordinates agreeing.

No full-node, linked-image or component gate is requested. A remaining
question is whether the history callees can themselves be rebuilt with
the observed retention, split and drop behavior on both map layouts.
