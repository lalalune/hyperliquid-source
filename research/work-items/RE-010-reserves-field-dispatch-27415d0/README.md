# RE-010 — Reserves field dispatch at `0x27415d0`

**0/655 differing bytes** on Linux x86-64 node #115 after placing 2 text `PC32` relocations (plus 33 `.rodata` jump-table `PC32` entries and 1 `.eh_frame` `PC32` entry in memory).
The raw rustc function differs in 8 bytes. The adjacent `.rodata` jump tables at `0x5f49ac` (13 length slots, `1..=13`) and `0x5f49e0` (20 length-1 byte slots, `'b'..='u'`) match with **0/132 differing bytes**.
The [offline log](offline.log) records 8 passing Rust unit tests and two
rejected one-byte corruptions.

Base commit `bdf0209e0c6575b86b7744231799e5ca62c6ec45`. The FDE at `.eh_frame+0xaa7a4`
(`.eh_frame_hdr+0x389bc`) covers `[0x27415d0, 0x274185f)` (655 bytes)
under the `zR` CIE with no LSDA. The object has matching CIE and FDE
instructions and no `.gcc_except_table` in the target codegen unit.

Only [`target_fn`](src/main.rs) and its jump table(s) are claimed byte-exact.
Rust enum/variant names and the opaque return alternative remain inferred.

## Behavior and evidence

- Accepts `input: &str` (pointer in `RSI`, byte length in `RDX`) and writes the
  two-byte `Parsed(Field)` result `(tag=0, field_code)` to the output slot in `RDI`
  (copied to `RAX`).
- Checks unsigned `(len - 1) <= 12` (`len` in `1..=13`);
  lengths outside that range branch straight to `+0x1ff` returning `Parsed(Field::Ignore)` (`(0, 22)`).
- Monomorphized twin of `0x2741340` for a deserializer error type whose `Ok(Field)` variant carries discriminant `0` instead of `9`; matches the same 28 `&str` field/alias names via adjacent 13-slot (`0x5f49ac`) and 20-slot (`0x5f49e0`) jump tables.

| Code | Inferred variant | Accepted key(s) | Result bytes `(+0, +1)` |
| --- | --- | --- | --- |
| 0 | `Dp` | `dp` | `(0, 0)` |
| 1 | `Du` | `du` | `(0, 1)` |
| 2 | `O` | `o` | `(0, 2)` |
| 3 | `Os` | `os` | `(0, 3)` |
| 4 | `Pmmt` | `pmmt` | `(0, 4)` |
| 5 | `Pmmu` | `pmmu` | `(0, 5)` |
| 6 | `Enabled` | `enabled`, `e` | `(0, 6)` |
| 7 | `Pmv` | `pmv` | `(0, 7)` |
| 8 | `Pma` | `pma` | `(0, 8)` |
| 9 | `Reserves` | `reserves`, `r` | `(0, 9)` |
| 10 | `UsdtUsdcPx` | `usdt_usdc_px`, `p` | `(0, 10)` |
| 11 | `Enp` | `enp`, `n` | `(0, 11)` |
| 12 | `Bl` | `bl`, `b` | `(0, 12)` |
| 13 | `Bog` | `bog` | `(0, 13)` |
| 14 | `Pmdl` | `pmdl` | `(0, 14)` |
| 15 | `Pml` | `pml` | `(0, 15)` |
| 16 | `Uobc` | `uobc` | `(0, 16)` |
| 17 | `Ubgl` | `ubgl` | `(0, 17)` |
| 18 | `Ubul` | `ubul` | `(0, 18)` |
| 19 | `Bwo` | `bwo` | `(0, 19)` |
| 20 | `Mbs` | `mbs` | `(0, 20)` |
| 21 | `UserToState` | `user_to_state`, `u` | `(0, 21)` |
| 22 | `Ignore` | default / mismatch (`+0x1ff`) | `(0, 22)` |

Total: 28 accepted field/alias names across 22 variants plus default `Ignore`.

## Verification summary

| Artifact | SHA-256 |
| --- | --- |
| Node #115 (`hl-node`) | `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` |
| Target window `[0x27415d0, 0x274185f)` | `306bf260a6f23045afb77c8e945aae6f6c3ee46949a4ef3427a1899d89736125` |
| Raw rustc `.text.target_fn` | `fd4f171c9ffe83dae53ad22fd434e86ff0a263eda52cc50da5c5817f5e214f5b` |
| Placed `.text.target_fn` (0/655 diff) | `306bf260a6f23045afb77c8e945aae6f6c3ee46949a4ef3427a1899d89736125` |
| Jump tables `0x5f49ac` + `0x5f49e0` (0/132 diff) | `a3b94f931ef87ab7604dc0ee36cc4491cea83444a4e8bbf80754e47019901120` |

## Offline reproduction

Uses plain `rustc 1.95.0 (59807616e 2026-04-14)` (`--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16`,
no `layout.py`, no inline asm, no custom LLVM flags):

```sh
sha256sum -c MANIFEST.sha256
python3 replay.py verify /tmp/neon_758_hl/hl-node
```
