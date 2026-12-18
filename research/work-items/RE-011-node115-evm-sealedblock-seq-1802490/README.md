# RE-011 · #3918 · SealedBlockWire byte-sequence reader

Slice A, bx_kg44v4m7_agent-1. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `ea53aa556998863ca617992ff3cab219a432f01f`.
Intended files: this packet, its targeted Python test, the EVM registry shard
and generated catalogue output. No gate change.

## Observation

The complete `.eh_frame` FDE at ELF VA `0x1802490..0x1802571` is 225 bytes.
The ownership packet identifies it by the referenced string
`struct SealedBlockWire with 2 elements`. It was absent from all registry shards.

The reader consumes a serde byte sequence, not a MessagePack array of nested
objects. An absent/exhausted iterator returns invalid length zero. Otherwise,
it checks the sequence counter for overflow and rejects the first byte as an
unsigned integer where `struct SealedHeaderWire` was expected. There is no
successful return in this monomorphization; the second field is unreachable.
The two strings distinguish the outer record from its first field.

## Reconstruction and comparison

The existing MIT `RE-011-alt-evm-decoders/harness` supplies the wire layouts and
locked dependencies. `header.rs` contains serde_derive 1.0.229 output for its
existing `SealedHeaderWire` declaration, with explicit inlining of deserialize
and the default unsigned-byte rejection. No inferred private source was copied.
The override preserves serde's default error semantics. It makes the rejection
visible to the caller, allowing the compiler to remove its unreachable success
path, as in #115. This is a source/code-generation model, not recovered source.

`verify.py --rebuild` copies the committed harness into ignored `work/`, replaces
only that derive with the committed implementation, and builds offline with
rustc 1.95.0, ThinLTO, optimization level 3 and overflow checks. It remaps the
serde_core source directory to the exact vendored path observed in #115.
Two independent compilations reproduce the complete, unmodified object section.
No target operands are inserted into the candidate.

- 225 bytes compared, 186 raw equal.
- 185/185 non-relocation bytes equal; zero differences outside ten actual
  four-byte object relocation fields (PC32, PLT32 and GOTPCREL).
- Ten exact object symbols map bijectively to ten target destinations.
- Complete referenced format bytes, borrowed-string record and text, both
  Expected vtables, and the panic Location/path are checked. The Location is
  `serde_core/src/de/value.rs`, line 1096, column 17.
- Both vtable callbacks are checked against complete target FDEs; the visitor's
  expected-type string is checked too. Three direct formatting/error helpers
  also pass complete-body comparisons outside their own relocation fields.
  These checks grant no additional windows.

## Evidence

Change types: non-ui

Test results: three Rust tests cover empty input, all 256 unsigned byte values,
and rejection before later fields. The Python tests check complete FDE bounds,
digests, opcode corruption, truncation and rejection of placed operands.
The full repository `make test` was interrupted during file 8 of 3,306;
its inventory is incomplete and is not claimed as passing. `make doctor`,
`make verify`, `make reproduce`, the overlap check and catalogue regeneration
passed. Catalogue initially rejected a missing body hash; the registry now
pins both the body and records.

The verifier additionally rejects a source variant without the inlined visitor,
a same-length wrong expected-type literal, and corruptions of code, call target,
format bytes, vtable size, Location, path and the vtable callback.

```sh
python3 research/work-items/RE-011-node115-evm-sealedblock-seq-1802490/verify.py --rebuild
python3 -m pytest -q tests/test_evm_sealedblock_seq_1802490_115.py
python3 tools/byte_window_overlaps.py
```

Proof of change: `body.bin` comes directly from the compiled STT_FUNC section;
`records.json` preserves every raw unequal offset, relocation, binding and
referenced-data check. `offline.log` contains actual offline commands/results.
The saved objects are removed before each link to prevent stale-CGU selection.

Runtime logs: `offline.log`. The captured node is only parsed and disassembled.

## Limits and next question

This closes one error-path reader, not general block decoding. It does not
establish successful header/body parsing, transitive helper identity, allocation
behavior, unwind metadata or whole-component equivalence. The GOT destinations
for Unexpected formatting and overflow panic remain pre-existing dependency
boundaries. The component identity gate and denominator are unchanged.

Next: the adjacent uncovered SealedHeaderWire byte reader at `0x18027b0` retains
its first-field decoder call and inlines rejection of its second field.
The signed inverse conversion at `0x176d6c0` also remains unmatched: the trial
source variants explored during this iteration had unequal extents and earned
no comparison credit.
