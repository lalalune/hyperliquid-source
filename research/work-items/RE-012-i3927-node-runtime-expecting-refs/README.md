# RE-012 — Node #115 First-Party `node-runtime` Unique `Visitor::expecting` Reference Placements (32 Newly Raw-Equal FDEs)

Component: `node-runtime` (issue `#3927`)
Target binary: `artifacts/node/115/hl-node` (Linux x86-64 ELF, 105,896,032 bytes)
Target SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`

## Scope

This packet independently resolves and places the single `R_X86_64_PC32` `.rodata` string-literal relocation across **32 unique first-party (`dependency: null`) `node-runtime` `Visitor::expecting` FDEs** (`800` B total, strictly disjoint from Batch 1's 9 new `hl_node` FDEs and Batch 2's 25 peer-relocation windows). Each target literal is required to have **exactly 1** standalone occurrence in node #115 `.rodata` (excluding `<literal> with ...` sequence-length error suffixes) before inspecting any target displacement; the single multi-hit `struct Hardfork` window (`0x2773f70`, 9 `.rodata` hits) is honestly left open.

## Summary

- **Upgraded first-party `node-runtime` windows**: **32** (`800` B total)
- **Newly 100% raw-equal first-party `node-runtime` FDEs (`relocations: null`)**: **32** (lifting `node-runtime` `raw_equal_windows` by `+32`, to `44` combined with Batch 2)
- **Relocations placed**: **32** unique `.rodata` `R_X86_64_PC32` references (`+128` raw-equal B, `672 -> 800 / 800` B)
- **Ambiguous windows honestly left open**: `1` (`node115-fp-w4-2773f70`, `struct Hardfork`, 9 `.rodata` hits)
- **New coverage extent / dependency drift / gate flips**: `0` new extent, `0` dependency drift, `identity` gate remains `false`

## Reproduction and Negative Controls

```bash
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-012-i3927-node-runtime-expecting-refs/rebuild.py --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_node_runtime_i3927_expecting_refs_115.py
(cd research/work-items/RE-012-i3927-node-runtime-expecting-refs && sha256sum -c MANIFEST.sha256)
```

Negative/corruption controls verified by `rebuild.py --self-test`:
- **32/32 `+8B` destination-shift controls** rejected
- **32/32 1-bit flip controls** outside placed relocation fields rejected
- **32/32 reversibility checks**: zeroing the 4-byte placed field recovers exact `unlinked_sha256`

## Evidence

Change types: non-ui

Proof of change: [comparison.json](comparison.json), [placed.bin](placed.bin), [rebuild.py](rebuild.py), [offline.log](offline.log), and [MANIFEST.sha256](MANIFEST.sha256) bind all 32 independently resolved `.rodata` VAs to target node #115 (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`), preserve every `prior_candidate` inline, and pass full staged `tools/byte_progress.py::load_coverage` verification in `tests/test_node_runtime_i3927_expecting_refs_115.py`.

Test results:
- `PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-012-i3927-node-runtime-expecting-refs/rebuild.py --self-test` -> `PASS: 32 node-runtime Visitor::expecting windows upgraded to 100% raw-equal`
- `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_node_runtime_i3927_expecting_refs_115.py` -> 2/2 OK
- `(cd research/work-items/RE-012-i3927-node-runtime-expecting-refs && sha256sum -c MANIFEST.sha256)` -> 5/5 OK

Remaining gaps: this batch leaves the `node-runtime` `identity` gate `false`. Remaining work includes the remaining unmatched first-party `node/src/*.rs` FDEs, remaining non-expecting relocation placements, and the 2 `extent-mismatch` listener bind polls (`0x2a64130`, `0x2b905a0`).
