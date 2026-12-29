# RE-010 — Perp limits field dispatch at `0x2b94110`

**0/1251 differing bytes** on Linux x86-64 node #115 after placing 1 text
`PC32` relocation (plus 26 `.rodata` jump-table `PC32` entries and 1
`.eh_frame` `PC32` entry in memory). The raw rustc function differs in 4 bytes.
The `.rodata` jump table at `0x607408` matches with **0/104 differing bytes**
across all 26 length slots (`13..=38`). The [offline log](offline.log) records
12 passing Rust unit tests and two rejected one-byte corruptions.

Base commit `bdf0209e0c6575b86b7744231799e5ca62c6ec45`. The FDE covers
`[0x2b94110, 0x2b945f3)` (1,251 bytes) under the `zR` CIE with no LSDA. The
object has matching CIE and FDE instructions and no `.gcc_except_table` in the
target codegen unit.

Only [`target_fn`](src/main.rs) is claimed byte-exact. Enum and variant names
and the opaque return alternative remain inferred.

## Behavior and evidence

1. Checks unsigned `(len - 13) <= 25` (`len` in `13..=38`); lengths outside
   that range branch straight to `+0x4da` returning `Parsed(Field::Ignore)`
   (`(9, 6)`).
2. Indexes the 26-entry signed-32-bit PC-relative jump table at `0x607408` to
   dispatch to six exact ASCII field checks (126 byte comparisons total):
   - length 13 (`+0x021`): `total_oi_cap2` -> `(9, 0)`
   - length 18 (`+0x36f`): `oi_sz_cap_per_perp` -> `(9, 1)`
   - length 17 (`+0x0ab`): `max_transfer_ntl2` -> `(9, 2)`
   - length 38 (`+0x15b`): `max_under_initial_margin_transfer_ntl2` -> `(9, 3)`
   - length 14 (`+0x2dd`): `daily_px_range` -> `(9, 4)`
   - length 26 (`+0x429`): `max_n_users_with_positions` -> `(9, 5)`
3. Any byte mismatch jumps to `+0x4da` returning `(9, 6)`.

## Verification summary

| Artifact | SHA-256 |
|---|---|
| Node #115 (`hl-node`) | `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` |
| Target window `[0x2b94110, 0x2b945f3)` | `da88d34dc22be34f950693c985c0d2a6a59838f696b55c12dec383ba6cacd1d6` |
| Raw rustc `.text.target_fn` | `784b6ddda5938321fedf8d930239caad2769663f3246ea4e1726fd19df7b9339` |
| Placed `.text.target_fn` (0/1251 diff) | `da88d34dc22be34f950693c985c0d2a6a59838f696b55c12dec383ba6cacd1d6` |
| Jump table `0x607408` (0/104 diff) | `b8630d46ab1c3abdb8b37aaaf41d1adde9a9d2eb549cd66c3ba32d554846bb23` |

## Reproduction

Uses plain `rustc 1.95.0 (59807616e 2026-04-14)` (`--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16`, no `layout.py`, no inline asm, no custom LLVM flags):

```sh
python3 replay.py verify /tmp/neon_758_hl/hl-node
```
