# RE-010 — Order field dispatch at `0x25d1050`

**0/718 differing bytes** on Linux x86-64 node #115 after placing 2 text `PC32` relocations (plus 48 `.rodata` jump-table `PC32` entries and 1 `.eh_frame` `PC32` entry in memory).
The raw rustc function differs in 8 bytes. The adjacent `.rodata` jump tables at `0x5efc60` (13 length slots, `1..=13`) and `0x5efc94` (35 length-1 byte slots, `'R'..='t'`) match with **0/192 differing bytes**.
The [offline log](offline.log) records 8 passing Rust unit tests and two
rejected one-byte corruptions.

Base commit `bdf0209e0c6575b86b7744231799e5ca62c6ec45`. The FDE at `.eh_frame+0x83be4`
(`.eh_frame_hdr+0x2e1a4`) covers `[0x25d1050, 0x25d131e)` (718 bytes)
under the `zR` CIE with no LSDA. The object has matching CIE and FDE
instructions and no `.gcc_except_table` in the target codegen unit.

Only [`target_fn`](src/main.rs) and its jump table(s) are claimed byte-exact.
Rust enum/variant names and the opaque return alternative remain inferred.

## Behavior and evidence

- Accepts `input: &[u8]` (pointer in `RSI`, byte length in `RDX`) and writes the
  two-byte `Parsed(Field)` result `(tag=9, field_code)` to the output slot in `RDI`
  (copied to `RAX`).
- Checks unsigned `(len - 1) <= 12` (`len` in `1..=13`);
  lengths outside that range branch straight to `+0x286` returning `Parsed(Field::Ignore)` (`(9, 9)`).
- Length 1 dispatches through a second adjacent 35-entry PC-relative jump table (`'R'..='t'`) at `0x5efc94` handling 10 single-byte keys (`R`, `S`, `b`, `c`, `d`, `i`, `l`, `r`, `s`, `t`), including case-sensitive pairs `r`/`R` and `s`/`S`.

| Code | Inferred variant | Accepted key(s) | Result bytes `(+0, +1)` |
| --- | --- | --- | --- |
| 0 | `Timestamp` | `timestamp`, `t` | `(9, 0)` |
| 1 | `Sz` | `sz`, `S` | `(9, 1)` |
| 2 | `ReduceOnly` | `reduceOnly`, `r` | `(9, 2)` |
| 3 | `Relationships` | `relationships`, `R` | `(9, 3)` |
| 4 | `Description` | `description`, `d` | `(9, 4)` |
| 5 | `Cloid` | `cloid`, `c` | `(9, 5)` |
| 6 | `Id` | `i`, `b` | `(9, 6)` |
| 7 | `Side` | `side`, `s` | `(9, 7)` |
| 8 | `LimitPx` | `limitPx`, `l` | `(9, 8)` |
| 9 | `Ignore` | default / mismatch (`+0x286`) | `(9, 9)` |

Total: 18 accepted field/alias names across 9 variants plus default `Ignore`.

## Verification summary

| Artifact | SHA-256 |
| --- | --- |
| Node #115 (`hl-node`) | `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` |
| Target window `[0x25d1050, 0x25d131e)` | `15f624d97d8630001c266df8a30a20561cc0c553cd471eb1fa6f1921ba123c2c` |
| Raw rustc `.text.target_fn` | `dc1f52ace3bbaa67bdd086520a1ed4c40772ba54e1ef6fc9e340b736ba689aa4` |
| Placed `.text.target_fn` (0/718 diff) | `15f624d97d8630001c266df8a30a20561cc0c553cd471eb1fa6f1921ba123c2c` |
| Jump tables `0x5efc60` + `0x5efc94` (0/192 diff) | `33120676b7329278a216087c203dfa2bee1731beee5194feece2280fdc6ec490` |

## Offline reproduction

Uses plain `rustc 1.95.0 (59807616e 2026-04-14)` (`--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16`,
no `layout.py`, no inline asm, no custom LLVM flags):

```sh
sha256sum -c MANIFEST.sha256
python3 replay.py verify /tmp/neon_758_hl/hl-node
```
