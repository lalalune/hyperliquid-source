# RE-001 · Issue #3906 · Sequenced L1Map insertion

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All observations come from static ELF reads and compilation. Neither captured executable ran.

## Result

One previously uncovered foundation FDE at `0x3f15740..0x3f1595f` spans 543 bytes.
The linked Rust body matches 524 bytes directly and all 523 bytes outside five
four-byte PC-relative fields. The FDE's CFI instructions agree and neither FDE
has an LSDA. The probe preserves the linked bytes unchanged in `body.bin`.
The compiler's relocation table supplies the fields. The offsets in
`records.json` use the instruction-end convention with addend -4 relative to
the resolved symbol or literal. No target displacement is written to the probe.

| Field offset | Node reference | Check |
| --- | --- | --- |
| 246 | `0x370cfd0` | B-tree vacant insertion, 455-byte FDE |
| 449 | `0x454c5e0` | Deque insertion, 354-byte FDE |
| 521 | `0x7c624d` | All 20 bytes of `Out of bounds access` |
| 528 | `0x647dc88` | Relative relocation to `base/src/l1_map/entry.rs`, line 64 column 17 |
| 539 | `0x64df770` | GOT relative relocation to `core::option::expect_failed` at `0x1680bd0` |

The verifier resolves both linked direct calls to the Rust symbols, checks the
two data objects on both sides, resolves the GOT slot and compares the panic
helper outside relocations. The one-CGU build inlines more code inside the
collection helpers than node #115. For identification, the same Rust types in
a 16-CGU build reproduce the B-tree callee outside relocations. The independent
[RE-002 residual census](../RE-002-node115-sysroot-residual-census/) supplies
the original compiler object for the deque callee, using its D128b carrier.
Its landing pad frees a vector at row offset 40 with 24-byte elements, consistent
with the B-tree cleanup at value offset 16. The 16-CGU entry itself spans 552
bytes and is excluded. No twin, helper, transitive call graph, vtable or
whole-component identity credit is claimed. The function denominator stays open.

## Reconstruction

An occupied entry bypasses construction. On a miss the closure reads a counter
at offset 64, stores its saturating successor and keeps the old value. It copies
two 20-byte inputs and a pair of words, zeroes two words and creates an empty
vector. The value stride is 104 bytes in the tree. The ring stores 128-byte
rows with the value at offset 24. A flat array-based carrier gave a different
store order in earlier trials. Grouping the sequence fields and using a pair
of scalar words reproduced the order in the issue's open lead. The Rust carrier
models these layout and behavior observations. Its names, packing, original
field types and business purpose remain inferences.

The harness compiles the integrated `sequenced_entry.rs` with the entry subset
of `src/node115-base/src/l1_map.rs`. The latter file also contains unrelated
Rust 2024 syntax. The projection preserves the method bodies, requests an
out-of-line generic method and formats the bounds check at its observed source
location. The location is a reconstructed input, not independent evidence
of the original spelling. The supporting build uses the same sources.
Both use rustc 1.95.0, edition 2021, ThinLTO, opt-level 3, checked overflow
and tikv-jemallocator 0.6.0.

## Offline replay

Run from the repository root with the repository’s vendored Cargo dependencies.
`verify.py` stages the template crate under ignored `work/` and never runs it.
Use `--write` only to regenerate the two compiler records after verification.

```sh
python3 research/work-items/RE-001-i3906-a-sequenced-entry/verify.py
python3 -m unittest -v tests/test_foundation_a_sequenced_entry_115.py
cargo +1.95.0 test --offline --locked --manifest-path src/node115-base/Cargo.toml
python3 tools/byte_window_overlaps.py
```

The Python controls flip a bit at every source byte and independently redirect
each node operand. They also reject wrong extents, CFI, literals, source
coordinates, GOT pointees, callee bodies and incomplete relocation tables.
The Rust test exercises both representations, repeated hits, promotion and
counter saturation.
