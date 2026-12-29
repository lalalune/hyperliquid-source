# RE-010 — Fee schedule field dispatch at `0x2742e00`

**0/1232 differing bytes** on Linux x86-64 node #115 after placing 1 text
`PC32` relocation (plus 23 `.rodata` jump-table `PC32` entries and 1
`.eh_frame` `PC32` entry in memory). The raw rustc function differs in 4 bytes.
The `.rodata` jump table at `0x5f4b7c` matches with **0/92 differing bytes**
across all 23 length slots (`5..=27`). The [offline log](offline.log) records
8 passing Rust unit tests and two rejected one-byte corruptions.

Base commit `bdf0209e0c6575b86b7744231799e5ca62c6ec45`. The FDE covers
`[0x2742e00, 0x27432d0)` (1,232 bytes) under the `zR` CIE with no LSDA. The
object has matching CIE and FDE instructions and no `.gcc_except_table` in the
target codegen unit.

Only [`target_fn`](src/main.rs) is claimed byte-exact. Enum and variant names
and the opaque return alternative remain inferred.

## Behavior and evidence

1. Checks unsigned `(len - 5) <= 22` (`len` in `5..=27`); lengths outside that
   range branch straight to `+0x4c7` returning `Parsed(Field::Ignore)` (`(9, 8)`).
2. Indexes the 23-entry signed-32-bit PC-relative jump table at `0x5f4b7c` to
   dispatch 8 accepted ASCII field names (`rates`, `tiers`, `referral_discount`,
   `referrer_keep`, `destination`, `extra_destination_fractions`,
   `stake_discount_tiers`, `weigh_spot_volume_double`), including the length-5
   `'r'`/`'t'` first-byte split.
3. Any byte mismatch jumps to `+0x4c7` returning `(9, 8)`.

## Verification summary

| Artifact | SHA-256 |
|---|---|
| Node #115 (`hl-node`) | `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` |
| Target window `[0x2742e00, 0x27432d0)` | `53be560937bcd579cca59def5d011a2142bc25dfbc1f55ee6f4f94cbcca26eda` |
| Raw rustc `.text.target_fn` | `20f06dd5cd3211691fd8db1a2018bdc877619ce4fb700d6f07e97f061159b608` |
| Placed `.text.target_fn` (0/1232 diff) | `53be560937bcd579cca59def5d011a2142bc25dfbc1f55ee6f4f94cbcca26eda` |
| Jump table `0x5f4b7c` (0/92 diff) | `cb75fefdf152d5f96735e455705aa86b6fa9c71ebc498cd4b6604cf428398ce0` |

## Reproduction

Uses plain `rustc 1.95.0 (59807616e 2026-04-14)` (`--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16`, no `layout.py`, no inline asm, no custom LLVM flags):

```sh
python3 replay.py verify /tmp/neon_758_hl/hl-node
```
