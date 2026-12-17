# RE-005: node #115 `L1Map<User, ValidatorState>` decode 0x4de6040 (partial) and its `Vec::dedup_by` helper 0x5b2d7c0

- **Target**: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only; the binary is parsed, never executed.
- **Build**: `cargo +1.95.0 build --release --offline` on `harness/` (opt-level 3, lto thin, overflow-checks, codegen-units 16, tikv-jemallocator 0.6.0), `RUSTFLAGS=-Csave-temps -Csymbol-mangling-version=v0`. No `-Z` flags.
- **Numbers**: every number below is printed by `rebuild.py` in `offline.log`.

## Result

| window | size | status |
|---|---|---|
| `0x5b2d7c0` `alloc::vec::Vec<(User, ValidatorState)>::dedup_by` with the L1Map last-wins closure | 499 B | **reproduces**: 499/499 raw-equal, no relocations. Newly registered as a `rust-alloc` dependency window (component `foundation`), not first-party serialization credit. |
| `0x4de6040` `<L1Map<User, ValidatorState> as Decode>::decode` | 453 B | **partial, not registered**. The compiled body is 452 B. The first 382 B match (all 358 non-relocation bytes). The one difference is at +382: #115 calls `driftsort_main` through GOT slot `0x64e8668` (`ff 15`, 6 B, slot RELATIVE to `0x4f3b530`), and the harness emits a direct `e8` call (5 B). After that call the target is shifted by one byte: 56/57 non-relocation bytes are equal. The difference is the `jmp` rel8 back across the shorter call (compiled +388). |

## Observations (from the binary)

- 0x4de6040 decodes a `Vec` of 96-byte rows with `decode_vec_with` (0x5826110, already registered) and the row decoder function pointer 0x542bfd0. On error (tag byte != 0x12) it returns `Err` with tag 1 at +0. Otherwise it runs the inlined `From<Vec<(K, V)>>`: a stable `sort_by` on the key (len < 2 skips; len < 21 calls `insertion_sort_shift_left` 0x53e6aa0; otherwise `driftsort_main` via the GOT), then `dedup_by` (0x5b2d7c0), then for len > 64 the `BTreeMap` `FromIterator` (0x51599d0) with the `isize::MIN` niche (`Large`), else `VecDeque::from` + `shrink_to(0)` (0x5801ca0, `Small`).
- 0x5b2d7c0 compares the 20-byte key at row +0 (16 + 4 bytes). On the first duplicate it **swaps** the current and previous rows before removing one, so the later row value wins. The harness closure: if the keys are equal, `std::mem::swap(a, b)` and return true.
- The out-of-line `From` at 0x4dc0330 calls the same `dedup_by` 0x5b2d7c0 and insertion sort 0x53e6aa0, but a different GOT `driftsort_main` (slot 0x64e8640, RELATIVE to 0x4f3b0f0) and a different `BTreeMap` `from_iter` (0x5166d60).

## Inferences

- The decode is `Ok(Self::from(decode_vec_with(d, row_decode)?))` with `From` inlined. Two other spellings are logged negatives with different sizes: `let rows = ...?; Ok(Self::from(rows))` gives 437 B and `.map(Self::from)` gives 427 B.
- Without the swap, the dedup closure compiles to a 268 B `dedup_by` (negative).
- User and ValidatorState are layout stand-ins: a 20-byte key at +0 and a 72-byte `!Drop` value, 96 bytes with align 8. The real field names are unknown. `L1Map` and `from_sorted_unique` follow `src/node115-base/src/l1_map.rs`. The base `from_unique_rows` rejects duplicates; this dedup-with-swap `From` is new evidence.

## Unknowns and next step

- **Why `driftsort_main` is reached through the GOT.** In this harness the intra-crate cross-CGU calls come out direct (PLT32) with `lto` thin, fat or off alike (checked during development, not part of `rebuild.py`). A GOT call to a local generic suggests an upstream, shared instance (compare other packets that use `-Zshare-generics`). That is not shown here, and no `-Z` flag is used. Until it is resolved, 0x4de6040 stays unregistered.
- 0x4dc0330 (297 B, out-of-line `From`) and 0x5ad0aa0 (740 B, the staking struct decode that calls it) have the same GOT residual.

## Files

- `harness/`: the cargo workspace (app plus the `bincode_fork` harness copied from RE-005-node115-serialization-box-record3-decode).
- `rebuild.py`: `--check`, `--rebuild`, `--write`, `--negative`. `bodies.bin`: compiled 0x5b2d7c0 (offset 0, 499 B) then compiled 0x4de6040 (offset 499, 452 B). `records.json`: the comparison records. `offline.log`: commands and outputs.
