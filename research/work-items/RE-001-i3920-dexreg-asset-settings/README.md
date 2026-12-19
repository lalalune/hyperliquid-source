# RE-001 #3920 · Dex-registry asset setting writers (0x448d090, 0x448c930)

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF virtual addresses. The captured program was never run.

- Component: `dex-registry` (#3920). Both functions were on the risk-p02 part list (#3916) only because of their addresses.
- Claim: two complete .eh_frame FDEs compare relocation-qualified with one Rust 1.95.0 build of [main.rs](main.rs):
  - `0x448d090..0x448d1ef` (351 B) matches `PerpDex::set_mode`: 321/351 raw, 319/319 outside eight relocation fields.
  - `0x448c930..0x448cac4` (404 B) matches `PerpDex::set`: 378/404 raw, 376/376 outside seven relocation fields.
  Every destination is checked in the target. Two new windows, no raw-equal window, no mismatch.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12, pyelftools 0.33, GNU c++filt and Rust 1.95.0:

```sh
d=research/work-items/RE-001-i3920-dexreg-asset-settings
python3 "$d/verify.py"
CARGO_TARGET_DIR=work/as cargo +1.95.0 test --release --offline --locked --manifest-path "$d/Cargo.toml"
python3 tests/test_dexreg_asset_settings_115.py
sha256sum -c "$d/MANIFEST.sha256"
```

`verify.py` builds the packet twice from empty Cargo homes. The build uses opt-level 3, overflow checks, ThinLTO with
16 codegen units, indexmap 2.7.1, hashbrown 0.15.2 (`inline-more`), chrono 0.4.38 and jemalloc, all from vendored
sources, with v0 symbols and saved objects. It requires the two builds to be identical, compares both functions and
rejects nine corruptions of each. `--write` refreshes `body.bin` (both bodies, `set_mode` first) and `records.json`.
[offline.log](offline.log) is the raw output, with the workspace prefix and cargo warnings removed.

## What the bodies do

Both functions take a 0x510-byte per-dex record (callers index a vector at `+0x7c8` of their state by `asset / 10000`)
and a `u64` asset key. They return a `u16`-tagged result: `0x1a2` is `Ok(())`, `0xf3` a unit error.

1. If the `Option<String>`-like field at `+0x378` is `None` (capacity niche `i64::MIN`, tested with `cmp 0, x; jo`),
   return error `0xf3`.
2. Get the `IndexMap<u64, AssetSetting>` entry at `+0x3c0`, inserting the default `{1.0, mode 1, None}` when vacant.
   SipHash (`0x47172c0`), `IndexMapCore::entry` (`0x3ed6200`) and `insert_unique` (`0x3ec87b0`) are direct calls.
3. `set_mode` changes only the mode byte at `+8`. On a change it clears the timestamp at `+0x10`, and for any
   mode except 0 it caps the value at `+0` with `minsd` against 3.0. `set` replaces the whole value unless value and
   mode already equal the arguments. The timestamp argument is passed by reference.
4. If the entry now equals the default, `OccupiedEntry::swap_remove_entry` (`0x4718320`) removes it.

The value is 32 bytes: `Limit { f64, mode u8 }` and `Option<chrono::NaiveDateTime>`. `NaiveDate` is a `NonZeroI32`
in chrono 0.4.38, so `None` is a zero dword at `+0x10`. That matches the `cmp dword ptr [rax + 0x10], 0` in both bodies
and the 12-byte copy in `set`. The first probe used a flat struct with `Option<(u32, u32)>`. It placed the mode at
`+0x14` and tested a byte tag, so it did not match.

## Source choices that the bytes decide

- The final test is `*s == AssetSetting::default()` with derived `PartialEq`. Explicit field tests give a merged tail
  and a different block order in `set_mode`.
- `set` compares `(value, mode)` as a tuple. `!(a == x && b == m)`, `a != x || b != m` and `Limit` inequality each
  address the mode byte through the reloaded pointer (`[rax + 8]`, one byte shorter). The target uses `[rcx + rdx + 8]`.
- Node #115 calls the u64 SipHash helper instead of inlining it. In the probe that happens only when IndexMaps with
  u64 keys and several value types are in use (`exercise` in main.rs, after
  [RE-002-node115-indexmap-raw-groups-link](../RE-002-node115-indexmap-raw-groups-link/probe.rs)). With `AssetSetting`
  alone, the two bodies come out at 316 and 369 bytes. Without any extra users, `IndexMap::entry` is called with the hash
inlined into it. These users are scaffolding and are not claimed.

| Object offset | `set_mode` | `set` | node #115 destination |
| --- | --- | --- | --- |
| hash | 60 | 71 | direct call, FDE 0x47172c0 |
| `IndexMapCore::entry` | 79 | 88 | direct call, FDE 0x3ed6200 |
| `RefMut::insert_unique` | 149 | 157 | direct call, FDE 0x3ec87b0 |
| constant 3.0 | 251 | (none) | 0x459608, bytes equal |
| constant 1.0 | 291 | 344 | 0x4592b0, bytes equal |
| `OccupiedEntry::swap_remove_entry` | 316 | 367 | direct call, FDE 0x4718320 |
| `Location` | 341 | 394 | 0x648bdb8, `.../indexmap/src/map/core/entry.rs:195:26`, line and column equal |
| `panic_bounds_check` | 347 | 400 | GOT 0x64df620, RELATIVE to FDE 0x1680cbf |

## Callers and ownership

- `set_mode` is reached through GOT slot `0x64e6c28` by indirect calls at `0x2913f88`, `0x50d3d58` and `0x50d4768`
  (FDEs `0x2913750`, `0x50d3530` and `0x50d3f40`).
- `set` is reached through slot `0x64e7c18` by calls at `0x2c4316c`, `0x55a355c` and `0x55a442c` (FDEs `0x2c425d0`,
  `0x55a2a50` and `0x55a3920`).
- These callers resolve the dex through `dex_clearinghouses_get_by_name` and perp asset names. The `set` loop at
  `0x2c430c0` walks 24-byte `(asset, value, mode)` items and stops at mode 3. That is why both windows are filed under
  `dex-registry`.

## Inferences and limits

- All names are stand-ins. What the value, mode and timestamp mean is not established, and neither is the field
  at `+0x378`.
- The error type is reduced to the variants these bodies need. Its other variants and payload size are not modelled.
- The called IndexMap helpers and the hash are not reconstructed or counted here.
