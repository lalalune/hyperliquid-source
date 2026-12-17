# RE-012-i3911-transport-fp-bound-relocations

- **Target:** Linux x86-64 `hl-node` `#115` (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, `105,896,032` bytes)
- **Component / Issue:** `transport` (`#3911`)
- **Scope:** Zero-peeking bound relocation placement for **17** newly uncovered `transport` byte-windows (**15 first-party `5,224 B`** + **2 `rust-core` `451 B`** = **`5,675 B`**) across **7** committed `RE-012-node115-*` packets (`registry-keys`, `receive-select`, `lock-profiles`, `ip-config-file`, `frame-read`, `greeting-write`, `ip-semaphore-constructor`), strictly disjoint from `RE-012-i3911-transport-fp-relocations`, `RE-012-i3911-transport-fp-relocations-wave3`, and `RE-012-i3911-transport-bound-relocations`.

## Method & Zero-Peeking Guarantee

1. Reads unlinked compiler object bytes pinned in each committed `RE-012-node115-*` packet (never peeking at target `.text` bytes during placement).
2. Computes every 4-byte displacement purely from the committed relocation records and symbol/slot bindings in each packet's `records.json`, using pure ELF `.rela.dyn`/`.got` metadata to resolve unrelaxed `R_X86_64_GOTPCREL(X)` target VAs to their unique `.got` slots and standard x86-64 psABI instruction encodings for `gotpcrelx-mov-lea`, `gotpcrelx-call`, and `gottpoff-ie-le` relaxations.
3. Only after placement completes, compares `placed.bin` against `artifacts/node/115/hl-node` `.text` and verifies 100.00% byte-for-byte raw equality across all 17 windows.

## Verified Results

- **Upgraded windows:** `17 / 17` (**15 first-party** + **2 `rust-core`**) -> **`17 / 17` 100.00% raw-equal (`5,675 / 5,675 B`)**
- **Relocations placed:** `208 / 208` (`0` surviving, `0` mismatches)
- **Raw-equal byte gain:** `+807 B` (`+750 B` first-party `transport` + `+57 B` `rust-core`)
- **Negative controls:** `+4`-byte window shift, `+8`-byte relocation shift across all `208` slots, 1-bit corruption on every window, and exact reversal (including relaxation opcode restoration) back to each window's `prior_source_body_sha256`.

## Reproduce

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -O research/work-items/RE-012-i3911-transport-fp-bound-relocations/rebuild.py --check --stage-check
PYTHONDONTWRITEBYTECODE=1 python3 -O -m unittest -v tests/test_transport_i3911_fp_bound_relocations_115.py
```
