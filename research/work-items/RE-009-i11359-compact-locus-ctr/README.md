# RE-009 #11359: compact Locus `ctr` under root slot 0 (child 10)

- Component ID: `abci`, hl-node #115 root inputs under #11359 (synchronization and validation with the real formats).
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`, 105,896,032 bytes, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: branch `hl-node-compact-locus-ctr-115` on `origin/main` (`8fb1d536f7924976b917c8d75f271a04bf761d9c`).
- Claim status: observation for the bindings below, re-derived from the ELF and executed offline via `tools/x86_115.py` by `verify.py`. The Rust reader is independently authored. Slot 0, slot 31, and every root-level gate remain open.
- Scope included: the complete compact reader for Locus child 10 `ctr` (Locus `+0xa78`, `0x100` bytes `[0xa78, 0xb78)` immediately before `qus`). Every descriptor in the `ctr` subtree has `drop == 0`; all 30 leaves live inline inside the fixed `0x100`-byte struct (7 top-level qwords `tn`, `vn`, `tc`, `sc`, `to`, `so`, `ad` plus 23 leaves inside nested `ctr.ac`: 4 qwords `p`, `m`, `l`, `L`, three 5-word groups `M`, `b`, `c`, and two `(word, Time)` pairs `s`, `t`).
- Scope excluded: Locus child 2 `scl`, the four unread row children of non-empty `cls` (`user_states`, `oracle`, `halted_assets`, `moh`), root slot 31 `hyper_evm`, any #115 state root value, real checkpoint parity, and replay.

## What changed

- `src/hl-node/src/checkpoint_root/locus_ctr.rs` (new, `#![forbid(unsafe_code)]`) reads the inline `0x100`-byte `ctr` subtree from a compact Exchange image with zero heap allocations, reusing `super::clocks::clock` and `super::group`.
- `src/hl-node/src/checkpoint_root.rs` registers `mod locus_ctr;` and `src/hl-node/src/checkpoint_root/locus.rs` populates `children[10]`.
- `src/hl-node/tests/checkpoint_locus.rs` updates the zero-image check from 14/16 to 15/16 known Locus children (leaving only `[0.2] scl`).
- `src/hl-node/tests/checkpoint_locus_ctr.rs` (new, 3 integration tests) independently derives the `[0, 10]` offset from `captures.tsv` row `0.10` and checks the zero image, a populated image covering all 30 leaves (`u64::MAX`, leap-day `2000-02-29`, pre-epoch `1969-12-31`), single-byte mutation isolation for every one of the 30 leaves, and invariance under unread tail padding (`+0x14..+0x18`, `+0x2c..+0x30`), clock flag nibbles, and adjacent bytes outside `[0xa78, 0xb78)`.

For a zero compact image the report now ends:

```text
; locus missing 1/16 children [0.2] scl
```

## Evidence

All addresses are ELF VAs, with exact half-open `[start, end)` `.eh_frame` FDE bounds verified against the pinned `#115` binary. `verify.py` uses Python 3 standard library plus repo-local `tools/x86_115.py` (no third-party packages required):

1. Authenticates `artifacts/node/115/hl-node` (`105,896,032` bytes, SHA-256 `a6e2897c...301`) and re-runs [RE-009-node115-locus-context-root-captures](../RE-009-node115-locus-context-root-captures/README.md) (`captures.tsv` row `0.10`: `ctr`, offset `0xa78`, descriptor `0x64794c0`, visit `0x3d2e000`, create `0x3d251d0`).
2. Verifies exact `.eh_frame` FDE ranges for all 17 functions in the `ctr` graph, all 7 descriptors via `R_X86_64_RELATIVE` relocations (`drop == 0`, exact size/align/visit/create), clock GOT slot `0x64df5a0 -> 0x141b1e0` and thunk `0x3d5e950`, all 4 group constructors (`0x3d251d0`, `0x3b83200`, `0x3b83430`, `0x41f7be0` allocating `0xc0`, `0xd8`, `0x78`, `0x30` bytes for 8, 9, 5, 2 children), both `0x798`-byte BLAKE3 leaf constructors (`0x14196d0`, `0x3d5e820`), and all 4 lane-runner arity checks.
3. Executes all 4 lane runners (`0x41ae850`, `0x41ad3c0`, `0x41ad070`, `0x41ae280`) directly via `tools/x86_115.py` across 41 child visits plus 4 wrong-arity rejections (returning `3` with zero child visits).
4. Executes `#115` `0x3d5e950 -> 0x141b1e0` across 107 calendar boundary and random 32-bit packed-date vectors (`0`, `1970-01-01`, `2000-02-29`, `1969-12-31`, `1900-02-28`, `-400-01-01`, `2026-12-31`, plus 100 random vectors).
5. Executes the complete `#115` `ctr` visitor graph end-to-end (`0x3d251d0` followed by `0x3d2e000` descending natively through all 4 group constructors, all 4 group visitors, all 4 lane runners, `0x14199b0`, `0x3d5e950`, and `0x141b1e0`; only allocator/OOM, placeholder drop, and leaf buffer allocation `0x14196d0`/`0x3d5e820` are hooked) on zero, populated, and padding/flag-mutated `0x100`-byte `ctr` buffers — matching all 30/30 leaves byte-for-byte against the independent specification.

| Raw path under `[0,10]` | Field | Offset from `ctr` (`+0xa78`) | Binary evidence (exact FDEs & descriptors) |
| --- | --- | --- | --- |
| (whole) | `ctr` | `+0x000..+0x100` (`0x100` B) | Descriptor `0x64794c0` (`drop=0`, `size=0x100`, `align=8`), create `0x3d251d0` `[0x3d251d0, 0x3d2523b)` (8 children, `0xc0` B), visit `0x3d2e000` `[0x3d2e000, 0x3d2e17c)`, 8-lane runner `0x41ae850` `[0x41ae850, 0x41aed5c)`. |
| `[0]..[5]`, `[7]` | `tn`, `vn`, `tc`, `sc`, `to`, `so`, `ad` | `+0xc8`, `+0xd0`, `+0xd8`, `+0xe0`, `+0xe8`, `+0xf0`, `+0xf8` | Descriptor `0x6473ff8` (`size=8`, `align=8`), qword leaf writer `0x14199b0` `[0x14199b0, 0x1419a59)`, create `0x14196d0` `[0x14196d0, 0x14198f8)`. |
| `[6]` | `ac` | `+0x00..+0xc8` (`0xc8` B) | Descriptor `0x6479650` (`drop=0`, `size=0xc8`, `align=8`), create `0x3b83200` `[0x3b83200, 0x3b83272)` (9 children, `0xd8` B), visit `0x3b83280` `[0x3b83280, 0x3b83421)`, 9-lane runner `0x41ad3c0` `[0x41ad3c0, 0x41ad994)`. |
| `[6,0]..[6,3]` | `p`, `m`, `l`, `L` | `ac +0x30`, `+0x38`, `+0x40`, `+0x48` | Descriptor `0x6473ff8` → qword writer `0x14199b0`. |
| `[6,4]..[6,6]` | `M`, `b`, `c` | `ac +0x50`, `+0x78`, `+0xa0` (`0x28` B each) | Descriptor `0x6474178` (`drop=0`, `size=0x28`, `align=8`), create `0x3b83430` `[0x3b83430, 0x3b83489)` (5 children, `0x78` B), visit `0x3b83490` `[0x3b83490, 0x3b83566)`, 5-lane runner `0x41ad070` `[0x41ad070, 0x41ad3bf)`; five qwords `t`, `s`, `c`, `u`, `l` at `+0x00..+0x28` (`0x6473ff8`). |
| `[6,7]`, `[6,8]` | `s`, `t` | `ac +0x00`, `+0x18` (`0x18` B each) | Descriptor `0x64741a0` (`drop=0`, `size=0x18`, `align=8`), create `0x41f7be0` `[0x41f7be0, 0x41f7c2d)` (2 children, `0x30` B), visit `0x4306a30` `[0x4306a30, 0x4306a95)`, 2-lane runner `0x41ae280` `[0x41ae280, 0x41ae3db)`: `[0]` `n` at `+0x00` (`0x6482968` → `0x14199b0`), `[1]` `t` at `+0x08..+0x14` (`0x6482708`, `size=0xc`, `align=4`, create `0x3d5e820` `[0x3d5e820, 0x3d5e94a)`, visit thunk `0x3d5e950` `[0x3d5e950, 0x3d5e956)` → GOT `0x64df5a0` → `0x141b1e0` `[0x141b1e0, 0x141b3a3)`). Bytes `+0x14..+0x18` are unread struct padding. |

This agrees with the named-side tables of [RE-009-node115-rmp-locus-ctr-root](../RE-009-node115-rmp-locus-ctr-root/README.md) and [RE-009-node115-rmp-locus-ctr-ac-root](../RE-009-node115-rmp-locus-ctr-ac-root/README.md).

## Implementation and tests

The Rust reader in `src/hl-node/src/checkpoint_root/locus_ctr.rs` is independently authored under `#![forbid(unsafe_code)]` with no `Cargo.toml` or `Cargo.lock` changes. Because every field in `ctr` is an unconditional raw qword (`0x14199b0`) or unconditional `PackedDateTime` (`0x141b1e0`) with zero heap allocations, `locus_ctr::subtree` is total over any `0x100`-byte slice.

Unit tests (`locus_ctr::tests`, 3 tests) and integration tests (`src/hl-node/tests/checkpoint_locus_ctr.rs`, 3 tests; plus updated `src/hl-node/tests/checkpoint_locus.rs`, 9 tests) cover:

- zero compact image: all 30 dense leaves (including `PackedDateTime(0, 0, 0)` → `-62_167_305_600` seconds LE64 + `0` LE32) and Locus reporting 15/16 known children (`; locus missing 1/16 children [0.2] scl`);
- populated compact image: distinct values across all 30 leaves (`u64::MAX`, leap day `2000-02-29T23:59:59`, pre-epoch `1969-12-31T00:00:01`);
- single-byte mutation isolation across every one of the 30 leaves;
- invariance under unread pair tail padding (`+0x14..+0x18`, `+0x2c..+0x30`), unread clock flag nibbles (bits `0..=3` of `date`), and immediately adjacent bytes (`+0xa77`, `+0xb78`).

## Reproduce

From the repository root with Python 3 (stdlib only) and the pinned target:

```sh
python3 -Bu research/work-items/RE-009-i11359-compact-locus-ctr/verify.py --check
```

With Rust 1.95.0 offline-locked tests included:

```sh
python3 -Bu research/work-items/RE-009-i11359-compact-locus-ctr/verify.py --check --cargo
```

`verify.py` rejects 30 of 30 mutation controls:

- 8 relocation rebindings (all 7 descriptor visit slots plus clock GOT slot `0x64df5a0`);
- 10 executed `#115` ELF byte edits (8 offset/shift edits verified to run cleanly with `ret == 4` and diverge from the 30-leaf tree; 2 constructor/runner arity edits verified to return `ret == 3`);
- 12 edits to Rust constants, child order in `locus_ctr.rs`, and `children[10]` wiring in `locus.rs`.

Output of `verify.py --check` is recorded verbatim in [offline.log](offline.log). All hashes are pinned in [MANIFEST.sha256](MANIFEST.sha256). Static analysis and offline instruction interpretation only: no captured binary was executed natively, and no network, chain data, key, signing, or paid sync was involved.

## Results and limitations

- Locus children with readers: on a zero compact image, 15/16 Locus children are known (`ctx`, empty `cls`, `ftr`, `ust`, `chn`, `pdl`, `uaR`, `blp`, `qus`, `ctr`, `uac`, `vlt`, `hcm`, `pmu`, `msc`); only `[0.2] scl` remains missing on a zero image. Non-empty `cls` still leaves `[0.1] cls` unknown due to 4/19 unread row fields (`user_states`, `oracle`, `halted_assets`, `moh`).
- Root slots still missing for any compact image: 2/59 (`[0] locus`, `[31] hyper_evm`). `compute_state_root` still refuses, so no `#115` state root value is produced or claimed.
- Real `#115` compact capture parity remains open.
- No byte-window registry change, and no progress gate change is requested.
