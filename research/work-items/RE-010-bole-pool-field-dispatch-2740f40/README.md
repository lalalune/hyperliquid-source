# RE-010 — BOLE pool serde field-name dispatcher at `0x2740f40`

**0/1010 differing bytes** on Linux x86-64 node #115 after placing 3
ELF `R_X86_64_PC32` relocation field(s) in the function. The raw `rustc`
function differs in 12/1010 bytes before placement.
The jump-table block at `0x5f4868` (`0x5f4868` (13 slots, len 1..=13); `0x5f489c` (15 slots, len 3 first-byte 'b'..'p'); `0x5f48d8` (20 slots, len 1 byte 'b'..'u')) matches
**0/192 differing bytes** across all 48 slots after
placement. The [offline log](offline.log) records 7 passing
Rust tests and two rejected one-byte corruptions.

Base commit `bdf0209e0c6575b86b7744231799e5ca62c6ec45`.
The byte-exact claim covers [`target_fn`](src/main.rs), its jump table(s),
and any referenced `.rodata.cst16` literals. Rust names and types are inferred.
The opaque alternative models an indirect return; this function only writes
the two bytes of `Parsed`.

## Behavior and evidence

`RDI` holds the indirect return slot; `RSI` and `RDX` supply the input slice
pointer and byte length. The function dispatches on length (and sub-tables
where present), verifies the exact input bytes, and stores `Field` discriminant
at `[rax+1]` and outer `FieldResult::Parsed` tag `9` at `[rax]`.

| Inferred `Field` | Accepted name(s) | Result bytes at +0, +1 |
| --- | --- | --- |
| `Dp` | `dp` | 9, 0 |
| `Du` | `du` | 9, 1 |
| `O` | `o` | 9, 2 |
| `Os` | `os` | 9, 3 |
| `Pmmt` | `pmmt` | 9, 4 |
| `Pmmu` | `pmmu` | 9, 5 |
| `Enabled` | `e`, `enabled` | 9, 6 |
| `Pmv` | `pmv` | 9, 7 |
| `Pma` | `pma` | 9, 8 |
| `Reserves` | `r`, `reserves` | 9, 9 |
| `UsdtUsdcPx` | `p`, `usdt_usdc_px` | 9, 10 |
| `Enp` | `n`, `enp` | 9, 11 |
| `Bl` | `b`, `bl` | 9, 12 |
| `Bog` | `bog` | 9, 13 |
| `Pmdl` | `pmdl` | 9, 14 |
| `Pml` | `pml` | 9, 15 |
| `Uobc` | `uobc` | 9, 16 |
| `Ubgl` | `ubgl` | 9, 17 |
| `Ubul` | `ubul` | 9, 18 |
| `Bwo` | `bwo` | 9, 19 |
| `Mbs` | `mbs` | 9, 20 |
| `UserToState` | `u`, `user_to_state` | 9, 21 |
| `Ignore` (default) | any other input | 9, 22 |

The [tests](src/tests.rs) verify every accepted name and alias, tag/offset layout,
empty through one-past-max lengths, exhaustive single-byte substitutions,
all proper prefixes and suffixes, delimited subslices, case/whitespace rejection,
and long padded inputs whose low length bytes match a valid name.

## Frame and RELA verification

[compare.py](compare.py) follows `.eh_frame_hdr+0x389ac` to
`.eh_frame+0xaa77c`. The FDE covers `[0x2740f40, 0x2741332)`,
matching the 24-byte `zR` CIE and empty augmentation (no LSDA, no
`.gcc_except_table` in the target CGU).

| Section and field | PC32 symbol | Addend | Symbol VA |
| --- | --- | --- | --- |
| `.text.target_fn` +0x13 | `.rodata.target_fn` | -4 | `0x5f4868` |
| `.text.target_fn` +0x32 | `.rodata.target_fn` | 108 | `0x5f4868` |
| `.text.target_fn` +0x1e5 | `.rodata.target_fn` | 48 | `0x5f4868` |
| `.rodata.target_fn` +4i (i = 0..47) | `.text.target_fn` | subtable target + 4i | `0x2740f40` |
| `.eh_frame` +0x20 | `.text.target_fn` | 0 | `0x2740f40` |

| Input | SHA-256 |
| --- | --- |
| Node #115 | `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` |
| Raw rustc function | `6996c8a8ff6c78a12b04a0563f25ab8bcb078911ed70e1e0a99ab4726cc0bbae` |
| Target and placed function | `3ad58b0fa508109164a7f292b8ef0e9c4c0eb2c415c27bb5a17eebe1d4efb7b5` |
| Target and placed jump table(s) | `81c43bdd71ee730dead6f8e85914f0fe0da49bd1abb64e4e9d3db616fc24dd06` |

## Offline reproduction

Run from this directory with Bash, GNU utilities, Python 3.10+ and a system linker.
[check.sh](check.sh) uses plain `rustc 1.95.0 (59807616e 2026-04-14)` with
`--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16`
(no `layout.py`, no inline assembly).

```sh
sha256sum -c MANIFEST.sha256
python3 replay.py verify /tmp/neon_758_hl/hl-node
```
