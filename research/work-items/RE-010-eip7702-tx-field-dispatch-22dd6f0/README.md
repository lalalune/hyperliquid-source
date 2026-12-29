# RE-010 — EIP-7702 transaction serde field-name dispatcher at `0x22dd6f0`

**0/974 differing bytes** on Linux x86-64 node #115 after placing 1
ELF `R_X86_64_PC32` relocation field(s) in the function. The raw `rustc`
function differs in 4/974 bytes before placement.
The jump-table block at `0x5e98c0` (`0x5e98c0` (19 slots, len 2..=20)) matches
**0/76 differing bytes** across all 19 slots after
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
| `ChainId` | `chainId` | 9, 0 |
| `Nonce` | `nonce` | 9, 1 |
| `GasLimit` | `gasLimit`, `gas` | 9, 2 |
| `MaxFeePerGas` | `maxFeePerGas` | 9, 3 |
| `MaxPriorityFeePerGas` | `maxPriorityFeePerGas` | 9, 4 |
| `To` | `to` | 9, 5 |
| `Value` | `value` | 9, 6 |
| `AccessList` | `accessList` | 9, 7 |
| `AuthorizationList` | `authorizationList` | 9, 8 |
| `Input` | `input` | 9, 9 |
| `Ignore` (default) | any other input | 9, 10 |

The [tests](src/tests.rs) verify every accepted name and alias, tag/offset layout,
empty through one-past-max lengths, exhaustive single-byte substitutions,
all proper prefixes and suffixes, delimited subslices, case/whitespace rejection,
and long padded inputs whose low length bytes match a valid name.

## Frame and RELA verification

[compare.py](compare.py) follows `.eh_frame_hdr+0x21abc` to
`.eh_frame+0x52df4`. The FDE covers `[0x22dd6f0, 0x22ddabe)`,
matching the 24-byte `zR` CIE and empty augmentation (no LSDA, no
`.gcc_except_table` in the target CGU).

| Section and field | PC32 symbol | Addend | Symbol VA |
| --- | --- | --- | --- |
| `.text.target_fn` +0x14 | `.rodata.target_fn` | -4 | `0x5e98c0` |
| `.rodata.target_fn` +4i (i = 0..18) | `.text.target_fn` | subtable target + 4i | `0x22dd6f0` |
| `.eh_frame` +0x20 | `.text.target_fn` | 0 | `0x22dd6f0` |

| Input | SHA-256 |
| --- | --- |
| Node #115 | `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` |
| Raw rustc function | `33264418d4d4460ee959e06c87bab88dfbf851c2ea33b4d2f5bc8952f05a13c5` |
| Target and placed function | `79c97cc12c9bdf474982b02e7b5110dd432ff6ecaae9f48f71b4c5a16da73b6a` |
| Target and placed jump table(s) | `31f67f72bbd5f27bb29555d8c3df72fcd6ac85eba0ba3aa619260a00a687115c` |

## Offline reproduction

Run from this directory with Bash, GNU utilities, Python 3.10+ and a system linker.
[check.sh](check.sh) uses plain `rustc 1.95.0 (59807616e 2026-04-14)` with
`--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16`
(no `layout.py`, no inline assembly).

```sh
sha256sum -c MANIFEST.sha256
python3 replay.py verify /tmp/neon_758_hl/hl-node
```
