# RE-010 — Short-key field dispatch at `0x2747610`

**0/666 differing bytes** on Linux x86-64 node #115 after placing 1 text `PC32` relocation (plus 4 `.rodata` jump-table `PC32` entries and 1 `.eh_frame` `PC32` entry in memory).
The raw rustc function differs in 4 bytes. The `.rodata` jump table at `0x5f5464` matches with **0/16 differing bytes** across all 4 length slots (`1..=4`).
The [offline log](offline.log) records 8 passing Rust unit tests and two
rejected one-byte corruptions.

Base commit `bdf0209e0c6575b86b7744231799e5ca62c6ec45`. The FDE at `.eh_frame+0xaab74`
(`.eh_frame_hdr+0x38ac4`) covers `[0x2747610, 0x27478aa)` (666 bytes)
under the `zR` CIE with no LSDA. The object has matching CIE and FDE
instructions and no `.gcc_except_table` in the target codegen unit.

Only [`target_fn`](src/main.rs) and its jump table(s) are claimed byte-exact.
Rust enum/variant names and the opaque return alternative remain inferred.

## Behavior and evidence

- Accepts `input: &str` (pointer in `RSI`, byte length in `RDX`) and writes the
  two-byte `Parsed(Field)` result `(tag=9, field_code)` to the output slot in `RDI`
  (copied to `RAX`).
- Checks unsigned `(len - 1) <= 3` (`len` in `1..=4`);
  lengths outside that range branch straight to `+0x1ef` returning `Parsed(Field::Ignore)` (`(9, 21)`).
- Matches 21 short `&str` keys of lengths 1–4 via a 4-slot length jump table (`1..=4`), lowering length-2 (`WORD`), length-3 (`WORD`/`BYTE` XOR-OR), and length-4 (`DWORD`) comparisons directly to immediates.

| Code | Inferred variant | Accepted key(s) | Result bytes `(+0, +1)` |
| --- | --- | --- | --- |
| 0 | `Nou` | `nou` | `(9, 0)` |
| 1 | `Nqu` | `nqu` | `(9, 1)` |
| 2 | `Fs` | `fs` | `(9, 2)` |
| 3 | `L` | `l` | `(9, 3)` |
| 4 | `Ndo` | `ndo` | `(9, 4)` |
| 5 | `Mut` | `mut` | `(9, 5)` |
| 6 | `Uoa` | `uoa` | `(9, 6)` |
| 7 | `Mdo` | `mdo` | `(9, 7)` |
| 8 | `Mdod` | `mdod` | `(9, 8)` |
| 9 | `Mnd` | `mnd` | `(9, 9)` |
| 10 | `Mao` | `mao` | `(9, 10)` |
| 11 | `Mnao` | `mnao` | `(9, 11)` |
| 12 | `Mnaq` | `mnaq` | `(9, 12)` |
| 13 | `Den` | `den` | `(9, 13)` |
| 14 | `Tem` | `tem` | `(9, 14)` |
| 15 | `Dts` | `dts` | `(9, 15)` |
| 16 | `Utd` | `utd` | `(9, 16)` |
| 17 | `Tto` | `tto` | `(9, 17)` |
| 18 | `Otq` | `otq` | `(9, 18)` |
| 19 | `Ots` | `ots` | `(9, 19)` |
| 20 | `Qts` | `qts` | `(9, 20)` |
| 21 | `Ignore` | default / mismatch (`+0x1ef`) | `(9, 21)` |

Total: 21 accepted field/alias names across 21 variants plus default `Ignore`.

## Verification summary

| Artifact | SHA-256 |
| --- | --- |
| Node #115 (`hl-node`) | `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` |
| Target window `[0x2747610, 0x27478aa)` | `81dd092bc389661ad9dd4edbfe8958e24de3c75461c5b93f5417f954e8c5cc9f` |
| Raw rustc `.text.target_fn` | `fd0a1026fc620d88a430c4be983d0a5ccffd47cc27944e802759014c7d9f0fde` |
| Placed `.text.target_fn` (0/666 diff) | `81dd092bc389661ad9dd4edbfe8958e24de3c75461c5b93f5417f954e8c5cc9f` |
| Jump table `0x5f5464` (0/16 diff) | `49feb3ee4f45c6bf584de8b8c35e8dbc0594f95b3463a3fb126181bfcbdd2fbc` |

## Offline reproduction

Uses plain `rustc 1.95.0 (59807616e 2026-04-14)` (`--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16`,
no `layout.py`, no inline asm, no custom LLVM flags):

```sh
sha256sum -c MANIFEST.sha256
python3 replay.py verify /tmp/neon_758_hl/hl-node
```
