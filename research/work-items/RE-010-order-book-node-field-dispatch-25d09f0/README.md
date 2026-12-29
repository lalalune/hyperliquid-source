# RE-010 — Order book node serde field-name dispatcher at `0x25d09f0`

**0/893 differing bytes** on Linux x86-64 node #115 after placing 2
ELF `R_X86_64_PC32` relocation field(s) in the function. The raw `rustc`
function differs in 8/893 bytes before placement.
The jump-table block at `0x5ef9cc` (`0x5ef9cc` (16 slots, len 1..=16); `0x5efa0c` (39 slots, len 1 byte 'O'..'u')) matches
**0/220 differing bytes** across all 55 slots after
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
| `PrevKey` | `p`, `prev_key` | 9, 0 |
| `NextKey` | `n`, `next_key` | 9, 1 |
| `IsPositionTpsl` | `i`, `is_position_tpsl` | 9, 2 |
| `RestingSz` | `r`, `resting_sz` | 9, 3 |
| `OrigSz` | `O`, `orig_sz` | 9, 4 |
| `PriorityRate` | `P`, `priority_rate` | 9, 5 |
| `User` | `u`, `user` | 9, 6 |
| `Tif` | `t`, `tif` | 9, 7 |
| `Core` | `c`, `core` | 9, 8 |
| `Oid` | `o`, `oid` | 9, 9 |
| `Ignore` (default) | any other input | 9, 10 |

The [tests](src/tests.rs) verify every accepted name and alias, tag/offset layout,
empty through one-past-max lengths, exhaustive single-byte substitutions,
all proper prefixes and suffixes, delimited subslices, case/whitespace rejection,
and long padded inputs whose low length bytes match a valid name.

## Frame and RELA verification

[compare.py](compare.py) follows `.eh_frame_hdr+0x2e18c` to
`.eh_frame+0x83ba8`. The FDE covers `[0x25d09f0, 0x25d0d6d)`,
matching the 24-byte `zR` CIE and empty augmentation (no LSDA, no
`.gcc_except_table` in the target CGU).

| Section and field | PC32 symbol | Addend | Symbol VA |
| --- | --- | --- | --- |
| `.text.target_fn` +0x13 | `.rodata.target_fn` | -4 | `0x5ef9cc` |
| `.text.target_fn` +0x32 | `.rodata.target_fn` | 60 | `0x5ef9cc` |
| `.rodata.target_fn` +4i (i = 0..54) | `.text.target_fn` | subtable target + 4i | `0x25d09f0` |
| `.eh_frame` +0x20 | `.text.target_fn` | 0 | `0x25d09f0` |

| Input | SHA-256 |
| --- | --- |
| Node #115 | `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` |
| Raw rustc function | `fafa5b222183bd7d1bc5630a70c046e8c6faad1820412502aed52ad71fbccc4f` |
| Target and placed function | `ca5bcf9f76dee536e1bb6ba4e951443011f30bc505eadf183eecf5721bd04d54` |
| Target and placed jump table(s) | `783fb14cbee30e73aaf898523ec2274ade456edb9ddb3284726a506e7359760d` |

## Offline reproduction

Run from this directory with Bash, GNU utilities, Python 3.10+ and a system linker.
[check.sh](check.sh) uses plain `rustc 1.95.0 (59807616e 2026-04-14)` with
`--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16`
(no `layout.py`, no inline assembly).

```sh
sha256sum -c MANIFEST.sha256
python3 replay.py verify /tmp/neon_758_hl/hl-node
```
