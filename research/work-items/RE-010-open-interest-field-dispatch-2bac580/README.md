# RE-010 — Open-interest field dispatch at `0x2bac580`

**0/969 differing bytes** on Linux x86-64 node #115 after placing 1 text
`PC32` relocation (plus 11 `.rodata` jump-table `PC32` entries and 1
`.eh_frame` `PC32` entry in memory). The raw rustc function differs in 4 bytes.
The `.rodata` jump table at `0x6091e0` matches with **0/44 differing bytes**
across all 11 length slots (`18..=28`). The [offline log](offline.log) records
10 passing Rust unit tests and two rejected one-byte corruptions.

Base commit `bdf0209e0c6575b86b7744231799e5ca62c6ec45`. The FDE covers
`[0x2bac580, 0x2bac949)` (969 bytes) under the `zR` CIE with no LSDA. The
object has matching CIE and FDE instructions and no `.gcc_except_table` in the
target codegen unit.

Only [`target_fn`](src/main.rs) is claimed byte-exact. Enum and variant names
and the opaque return alternative remain inferred.

## Behavior and evidence

1. Checks unsigned `(len - 18) <= 10` (`len` in `18..=28`); lengths outside
   that range branch straight to `+0x3c0` returning `Parsed(Field::Ignore)`
   (`(9, 4)`).
2. Indexes the 11-entry signed-32-bit PC-relative jump table at `0x6091e0` to
   dispatch to four exact ASCII field checks (99 byte comparisons total):
   - length 18 (`+0x021`): `asset_to_recent_oi` -> `(9, 0)`
   - length 26 (`+0x1f1`): `override_max_oi_per_second` -> `(9, 1)`
   - length 28 (`+0x2fb`): `reset_recent_oi_bucket_guard` -> `(9, 2)`
   - length 27 (`+0x0dd`): `assets_at_open_interest_cap` -> `(9, 3)`
3. Any byte mismatch jumps to `+0x3c0` returning `(9, 4)`.

## Verification summary

| Artifact | SHA-256 |
|---|---|
| Node #115 (`hl-node`) | `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` |
| Target window `[0x2bac580, 0x2bac949)` | `85390b2132f06c0acd6850593e33f60ff18871d5bb5680fd42b21c321b018deb` |
| Raw rustc `.text.target_fn` | `c55a8fe10711cd8396cc9e6315974ab4fed3a9b05dd7f994a7a16a7fc2ba6acf` |
| Placed `.text.target_fn` (0/969 diff) | `85390b2132f06c0acd6850593e33f60ff18871d5bb5680fd42b21c321b018deb` |
| Jump table `0x6091e0` (0/44 diff) | `6eb2847312758835e15042094206c049026caa32e553f0e4f9095ac2f5b2655b` |

## Reproduction

Uses plain `rustc 1.95.0 (59807616e 2026-04-14)` (`--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16`, no `layout.py`, no inline asm, no custom LLVM flags):

```sh
python3 replay.py verify /tmp/neon_758_hl/hl-node
```
