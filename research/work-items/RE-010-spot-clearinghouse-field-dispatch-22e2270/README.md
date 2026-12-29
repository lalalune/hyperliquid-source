# RE-010 — SpotClearinghouse state serde field-name dispatcher at `0x22e2270`

**0/2106 differing bytes** on Linux x86-64 node #115 after placing 1
ELF `R_X86_64_PC32` relocation field(s) in the function. The raw `rustc`
function differs in 4/2106 bytes before placement.
The jump-table block at `0x5e9b28` (`0x5e9b28` (32 slots, len 3..=34)) matches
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
| `Meta` | `meta` | 9, 0 |
| `UserStates` | `user_states` | 9, 1 |
| `DailyExchangeScaledAndRawVlms` | `daily_exchange_scaled_and_raw_vlms` | 9, 2 |
| `TokenToGenesis` | `token_to_genesis` | 9, 3 |
| `TokenToMaxSupply` | `token_to_max_supply` | 9, 4 |
| `TokenFeesCollected` | `token_fees_collected` | 9, 5 |
| `NativeToken` | `native_token` | 9, 6 |
| `SpotDustingOptedOutUsers` | `spot_dusting_opted_out_users` | 9, 7 |
| `EvmTransferEscrows` | `evm_transfer_escrows` | 9, 8 |
| `Eec` | `eec` | 9, 9 |
| `Eebl` | `eebl` | 9, 10 |
| `TokenToPendingEvmContract` | `token_to_pending_evm_contract` | 9, 11 |
| `Pmr` | `pmr` | 9, 12 |
| `Soh` | `soh` | 9, 13 |
| `Ignore` (default) | any other input | 9, 14 |

The [tests](src/tests.rs) verify every accepted name and alias, tag/offset layout,
empty through one-past-max lengths, exhaustive single-byte substitutions,
all proper prefixes and suffixes, delimited subslices, case/whitespace rejection,
and long padded inputs whose low length bytes match a valid name.

## Frame and RELA verification

[compare.py](compare.py) follows `.eh_frame_hdr+0x21b94` to
`.eh_frame+0x530f0`. The FDE covers `[0x22e2270, 0x22e2aaa)`,
matching the 24-byte `zR` CIE and empty augmentation (no LSDA, no
`.gcc_except_table` in the target CGU).

| Section and field | PC32 symbol | Addend | Symbol VA |
| --- | --- | --- | --- |
| `.text.target_fn` +0x14 | `.rodata.target_fn` | -4 | `0x5e9b28` |
| `.rodata.target_fn` +4i (i = 0..31) | `.text.target_fn` | subtable target + 4i | `0x22e2270` |
| `.eh_frame` +0x20 | `.text.target_fn` | 0 | `0x22e2270` |

| Input | SHA-256 |
| --- | --- |
| Node #115 | `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` |
| Raw rustc function | `8e9b31fe29dd7a8587b3f352b2414c3d2838291c06eb3283c578e691e4db2373` |
| Target and placed function | `3d881a71d03f66cf8824e979adbe4185cf74e4dbf880c856f787716fcf69c5a3` |
| Target and placed jump table(s) | `16861a0f5fede7186c81bb0e8da1b9662d31c8c3343c1b1641ae3623837d5a97` |

## Offline reproduction

Run from this directory with Bash, GNU utilities, Python 3.10+ and a system linker.
[check.sh](check.sh) uses plain `rustc 1.95.0 (59807616e 2026-04-14)` with
`--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16`
(no `layout.py`, no inline assembly).

```sh
sha256sum -c MANIFEST.sha256
python3 replay.py verify /tmp/neon_758_hl/hl-node
```
