# RE-010 — Reserves field dispatch at `0x2741340`

**0/655 differing bytes** on Linux x86-64 node #115 after placing 2 text `PC32` relocations (plus 33 `.rodata` jump-table `PC32` entries and 1 `.eh_frame` `PC32` entry in memory).
The raw rustc function differs in 8 bytes. The adjacent `.rodata` jump tables at `0x5f4928` (13 length slots, `1..=13`) and `0x5f495c` (20 length-1 byte slots, `'b'..='u'`) match with **0/132 differing bytes**.
The [offline log](offline.log) records 8 passing Rust unit tests and two
rejected one-byte corruptions.

Base commit `bdf0209e0c6575b86b7744231799e5ca62c6ec45`. The FDE at `.eh_frame+0xaa790`
(`.eh_frame_hdr+0x389b4`) covers `[0x2741340, 0x27415cf)` (655 bytes)
under the `zR` CIE with no LSDA. The object has matching CIE and FDE
instructions and no `.gcc_except_table` in the target codegen unit.

Only [`target_fn`](src/main.rs) and its jump table(s) are claimed byte-exact.
Rust enum/variant names and the opaque return alternative remain inferred.

## Behavior and evidence

- Accepts `input: &str` (pointer in `RSI`, byte length in `RDX`) and writes the
  two-byte `Parsed(Field)` result `(tag=9, field_code)` to the output slot in `RDI`
  (copied to `RAX`).
- Checks unsigned `(len - 1) <= 12` (`len` in `1..=13`);
  lengths outside that range branch straight to `+0x1ff` returning `Parsed(Field::Ignore)` (`(9, 22)`).
- Matches 28 `&str` field/alias names across 22 variants using a 13-slot length jump table (`1..=13`) at `0x5f4928` plus an adjacent 20-slot length-1 jump table (`'b'..='u'`) at `0x5f495c`, returning outer tag `9` (`Parsed(Field) = 9`).

| Code | Inferred variant | Accepted key(s) | Result bytes `(+0, +1)` |
| --- | --- | --- | --- |
| 0 | `Dp` | `dp` | `(9, 0)` |
| 1 | `Du` | `du` | `(9, 1)` |
| 2 | `O` | `o` | `(9, 2)` |
| 3 | `Os` | `os` | `(9, 3)` |
| 4 | `Pmmt` | `pmmt` | `(9, 4)` |
| 5 | `Pmmu` | `pmmu` | `(9, 5)` |
| 6 | `Enabled` | `enabled`, `e` | `(9, 6)` |
| 7 | `Pmv` | `pmv` | `(9, 7)` |
| 8 | `Pma` | `pma` | `(9, 8)` |
| 9 | `Reserves` | `reserves`, `r` | `(9, 9)` |
| 10 | `UsdtUsdcPx` | `usdt_usdc_px`, `p` | `(9, 10)` |
| 11 | `Enp` | `enp`, `n` | `(9, 11)` |
| 12 | `Bl` | `bl`, `b` | `(9, 12)` |
| 13 | `Bog` | `bog` | `(9, 13)` |
| 14 | `Pmdl` | `pmdl` | `(9, 14)` |
| 15 | `Pml` | `pml` | `(9, 15)` |
| 16 | `Uobc` | `uobc` | `(9, 16)` |
| 17 | `Ubgl` | `ubgl` | `(9, 17)` |
| 18 | `Ubul` | `ubul` | `(9, 18)` |
| 19 | `Bwo` | `bwo` | `(9, 19)` |
| 20 | `Mbs` | `mbs` | `(9, 20)` |
| 21 | `UserToState` | `user_to_state`, `u` | `(9, 21)` |
| 22 | `Ignore` | default / mismatch (`+0x1ff`) | `(9, 22)` |

Total: 28 accepted field/alias names across 22 variants plus default `Ignore`.

## Verification summary

| Artifact | SHA-256 |
| --- | --- |
| Node #115 (`hl-node`) | `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` |
| Target window `[0x2741340, 0x27415cf)` | `0ad99e9978017a88ab3c01d384d8185310d248eb88c0e2917347ec58b7fd5960` |
| Raw rustc `.text.target_fn` | `91c7ccd6a1bf3b7916dbfe8b424f456bd593ec83192c260745cf6fdabfcb4d66` |
| Placed `.text.target_fn` (0/655 diff) | `0ad99e9978017a88ab3c01d384d8185310d248eb88c0e2917347ec58b7fd5960` |
| Jump tables `0x5f4928` + `0x5f495c` (0/132 diff) | `d84b73332ff7776833418a576fc4f6fbe6358993e4e5ee1ba18eb4d207836a7a` |

## Offline reproduction

Uses plain `rustc 1.95.0 (59807616e 2026-04-14)` (`--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16`,
no `layout.py`, no inline asm, no custom LLVM flags):

```sh
sha256sum -c MANIFEST.sha256
python3 replay.py verify /tmp/neon_758_hl/hl-node
```
