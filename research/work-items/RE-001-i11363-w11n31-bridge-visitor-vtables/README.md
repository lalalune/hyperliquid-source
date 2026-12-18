# RE-001 / #11363 / #3929: bridge visitor formatting vtable family

Component: bridge. Worker 31, new non-text evidence only. Target: Linux x86-64
hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `d448906aa8ddf1433cf75a57e8d4757c278f0a54`, supplied coordinator/w11 snapshot.
The checkout was clean; branch `codex/next-eleven-31` was created from that ref.
No fetch, target execution, network access, shared-file edits, or gate changes.
All new Rust and replay code is independently authored MIT.

## Bounded question and prior evidence

Can a real Rust build reproduce every vtable associated with the 18 bridge
visitor formatting labels already mapped in `research/byte-windows/fp-bridge.json`?
`seeds.json` freezes those 54 formatter addresses, three per label. These are
leads, not newly recovered functions. The previous
`RE-001-i3917-bridge-relocations-raw-equal` packet compares the formatter **code**,
not this vtable family. Searches of existing packet README/Python files for
Bridge2 table addresses `6424b10`, `643c1f8`, `6481320`, `6489b40`, `64bb7e8`
found no prior packet. Searching all 73 table addresses found only a file-offset/VA
collision in `RE-001-node115-loc-edge-449beff`: its source Location VA is
`0x648bfc0`, while `0x6489fc0` is its file offset, not our vtable VA.
No earlier worker packet is restored or repeated.

This family is defined by those 18 labels, not all bridge trait objects or all
formatting visitors in the node. The exhaustive `.rela.dyn` scan finds 73
method-pointer entries to the 54 seed methods. Each belongs to a complete
32-byte table in `.data.rel.ro`. The tables are not one contiguous section.
The #11389 bridge reader comparison, reserved address `0x3eca790`, and
`margin_tiers.rs` are excluded.

## Observations

`observations.json` contains every table's ELF VA, file offset, raw bytes,
relocation, resolved bytes, label, and 258 instruction-boundary-checked LEA xrefs.
All addresses are ELF virtual addresses, without a guessed analysis rebase.
For example, the five Bridge2 tables are at `0x6424b10`, `0x643c1f8`,
`0x6481320`, `0x6489b40`, and `0x64bb7e8`.

Each table has this four-word layout:

| Offset | Meaning | Observed value |
| --- | --- | --- |
| 0 | drop slot | zero, no relocation |
| 8 | concrete visitor size | zero |
| 16 | concrete visitor alignment | one |
| 24 | formatting method | zero on disk; one `R_X86_64_RELATIVE`, symbol index zero, addend = formatter VA |

All table starts are 8-byte aligned. The freshly compiled table sections have
alignment 8; the visitor's alignment is 1. The 32-byte extent is supported by
the independently emitted single-method vtable and its complete relocation
set, rather than treating a neighboring pointer as a function boundary.
Exact original Rust trait/type names are not recovered by these bytes; the
single-method `Expected` model is a layout/behavior inference.

The replay checks each 25-byte formatter against its actual FDE extent,
decodes the output-writer dispatch, checks the sole string LEA, exact label and
length, and the final tail jump. This establishes a literal-only formatting
operation with writer-result propagation, not a deserializer implementation.
It retains all 54 bodies and disassemblies as supporting observations, without
claiming new text recovery. Table xrefs are decoded from containing FDE starts;
this verifies instruction boundaries, not whole-reader semantics.

## Independent build and comparison

`visitors.rs` defines 18 zero-sized types implementing a formatting-only trait.
Exported references force rustc to emit genuine vtables. No hand-authored byte
arrays, assembly, captured code, external crates, Cargo graph, or source copying
are used. The replay compiles twice with installed rustc **1.95.0**, edition
2021, optimization 3, one codegen unit, v0 symbol mangling, object output.
Both object files must be byte identical. It follows the exported fat-pointer
relocation to the table and that table's method relocation to the actual
compiler-emitted function; it does not identify tables merely by byte pattern.

All 73 complete on-disk table payloads agree with the compiled 32-byte payloads.
The compiler emits one `R_X86_64_64` method relocation at +24; the target dynamic
relocation is `R_X86_64_RELATIVE`. The replay resolves the compiler relocation
through the label-to-target-copy binding and compares all four resolved words.
It validates relocation type, offset, symbol index and addend on the target.
No bytes are masked. The original relocation encodings differ and are not
claimed byte-identical; no target-positioned linked ELF is produced.

**Important retained mismatch:** fresh non-LTO formatter bodies are 21 bytes,
versus 25 in the target. The fresh method calls `Formatter::write_str` through
a GOT relocation; the target has inlined that writer dispatch. Fresh labels,
lengths, helper symbol and complete function extents are checked and retained.
The method bindings are semantic bindings, not freshly proven code identity.
The preexisting code comparison is not converted into new credit here.

## Replay and controls

From repository root, with installed pyelftools, capstone and rustc 1.95.0:

```sh
python3 research/work-items/RE-001-i11363-w11n31-bridge-visitor-vtables/replay.py
(cd research/work-items/RE-001-i11363-w11n31-bridge-visitor-vtables && python3 replay.py)
(cd research/work-items/RE-001-i11363-w11n31-bridge-visitor-vtables && sha256sum -c MANIFEST.sha256)
```

No arguments are required. The replay authenticates the target first, reads it
statically, builds in a temporary directory inside this packet, and runs only
its own offline Rust tests. Temporary builds are removed. Existing observations
must agree exactly; elapsed test timing alone is normalized in the stored log.

All **3,212 controls are rejected**. For each table, controls reject all 32 single-byte corruptions, five wrong
extents (0, 23, 24, 31, 33), missing/duplicate relocation, wrong slot/type/symbol,
shifted method address, and substitution of another same-layout visitor method.
The Rust tests exercise all 18 literal outputs, ignored width/precision flags,
and writer capacities zero, one below, equal to, and one above the exact label
length. They check one write call and unchanged output on failure. These test
the independent reconstruction against the static dispatch contract; they do
not execute target code or claim runtime differential validation.

## Validation and limits

See `replay.log`, `prerequisites.log`, `reproduce.log`, and `audit.json` for exact
results and tools. `make doctor verify` and `make -j2 reproduce` are the repository
checks for this static evidence packet. Doctor still reports that the full
node's exact rebuild evidence is incomplete. The family comparison does not
alter any registry, progress number, or full-scope acceptance gate.

Unresolved: fresh formatter instruction identity, original trait names,
visitor deserialization behavior, caller/helper closure, linker placement,
whole `.data.rel.ro` and `.rela.dyn` reconstruction, and whole-node equivalence.
The next bounded question is whether the already-established formatter build
recipe can emit this family with the same inlined writer dispatch and linked
vtable placement, while preserving real compiler relocations.
