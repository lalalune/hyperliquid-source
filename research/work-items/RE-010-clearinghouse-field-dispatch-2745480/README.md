# RE-010 — Clearinghouse state serde field-name dispatcher at `0x2745480`

**0/1128 differing bytes** on Linux x86-64 node #115 after placing 1
ELF `R_X86_64_PC32` relocation field(s) in the function. The raw `rustc`
function differs in 4/1128 bytes before placement.
The jump-table block at `0x5f5068` (`0x5f5068` (32 slots, len 2..=33)) matches
**0/128 differing bytes** across all 32 slots after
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
| `UserToState` | `user_to_state` | 9, 0 |
| `UsersWithPositions` | `users_with_positions` | 9, 1 |
| `CheckAllUsersForLiquidatables` | `check_all_users_for_liquidatables` | 9, 2 |
| `AssetToOi` | `asset_to_oi`, `asset_to_oi_szi` | 9, 3 |
| `OpenOrderTracker` | `open_order_tracker` | 9, 4 |
| `Ar` | `ar` | 9, 5 |
| `Ignore` (default) | any other input | 9, 6 |

The [tests](src/tests.rs) verify every accepted name and alias, tag/offset layout,
empty through one-past-max lengths, exhaustive single-byte substitutions,
all proper prefixes and suffixes, delimited subslices, case/whitespace rejection,
and long padded inputs whose low length bytes match a valid name.

## Frame and RELA verification

[compare.py](compare.py) follows `.eh_frame_hdr+0x38a74` to
`.eh_frame+0xaa934`. The FDE covers `[0x2745480, 0x27458e8)`,
matching the 24-byte `zR` CIE and empty augmentation (no LSDA, no
`.gcc_except_table` in the target CGU).

| Section and field | PC32 symbol | Addend | Symbol VA |
| --- | --- | --- | --- |
| `.text.target_fn` +0x14 | `.rodata.target_fn` | -4 | `0x5f5068` |
| `.rodata.target_fn` +4i (i = 0..31) | `.text.target_fn` | subtable target + 4i | `0x2745480` |
| `.eh_frame` +0x20 | `.text.target_fn` | 0 | `0x2745480` |

| Input | SHA-256 |
| --- | --- |
| Node #115 | `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` |
| Raw rustc function | `abdfa780105b6cdcaf390e3d55777eb350a0dc378076af97e5ca529ec10dc557` |
| Target and placed function | `fca758b2a2ecc77deb53cce1c7d776a94ea7b3f22889211ba01c54126ffba82d` |
| Target and placed jump table(s) | `185323531a273289985eb5b16b3d53952bbc2afe57f678fccd2823ab079a9700` |

## Offline reproduction

Run from this directory with Bash, GNU utilities, Python 3.10+ and a system linker.
[check.sh](check.sh) uses plain `rustc 1.95.0 (59807616e 2026-04-14)` with
`--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16`
(no `layout.py`, no inline assembly).

```sh
sha256sum -c MANIFEST.sha256
python3 replay.py verify /tmp/neon_758_hl/hl-node
```
