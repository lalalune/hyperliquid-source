# RE-010 — EVM block header serde field-name dispatcher at `0x22e0b30`

**0/2731 differing bytes** on Linux x86-64 node #115 after placing 3
ELF `R_X86_64_PC32` relocation field(s) in the function. The raw `rustc`
function differs in 12/2731 bytes before placement.
The jump-table block at `0x5e99dc` (`0x5e99dc` (17 slots, len 5..=21); `0x5e9a20` (16 slots, inner subtable 1); `0x5e9a60` (16 slots, inner subtable 2)) matches
**0/196 differing bytes** across all 49 slots after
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
| `ParentHash` | `parentHash` | 9, 0 |
| `OmmersHash` | `ommersHash`, `sha3Uncles` | 9, 1 |
| `Beneficiary` | `beneficiary`, `miner` | 9, 2 |
| `StateRoot` | `stateRoot` | 9, 3 |
| `TransactionsRoot` | `transactionsRoot` | 9, 4 |
| `ReceiptsRoot` | `receiptsRoot` | 9, 5 |
| `LogsBloom` | `logsBloom` | 9, 6 |
| `Difficulty` | `difficulty` | 9, 7 |
| `Number` | `number` | 9, 8 |
| `GasLimit` | `gasLimit` | 9, 9 |
| `GasUsed` | `gasUsed` | 9, 10 |
| `Timestamp` | `timestamp` | 9, 11 |
| `ExtraData` | `extraData` | 9, 12 |
| `MixHash` | `mixHash` | 9, 13 |
| `Nonce` | `nonce` | 9, 14 |
| `BaseFeePerGas` | `baseFeePerGas` | 9, 15 |
| `WithdrawalsRoot` | `withdrawalsRoot` | 9, 16 |
| `BlobGasUsed` | `blobGasUsed` | 9, 17 |
| `ExcessBlobGas` | `excessBlobGas` | 9, 18 |
| `ParentBeaconBlockRoot` | `parentBeaconBlockRoot` | 9, 19 |
| `RequestsHash` | `requestsHash` | 9, 20 |
| `BlockAccessListHash` | `blockAccessListHash` | 9, 21 |
| `SlotNumber` | `slotNumber` | 9, 22 |
| `Ignore` (default) | any other input | 9, 23 |

The [tests](src/tests.rs) verify every accepted name and alias, tag/offset layout,
empty through one-past-max lengths, exhaustive single-byte substitutions,
all proper prefixes and suffixes, delimited subslices, case/whitespace rejection,
and long padded inputs whose low length bytes match a valid name.

## Frame and RELA verification

[compare.py](compare.py) follows `.eh_frame_hdr+0x21b4c` to
`.eh_frame+0x5300c`. The FDE covers `[0x22e0b30, 0x22e15db)`,
matching the 24-byte `zR` CIE and empty augmentation (no LSDA, no
`.gcc_except_table` in the target CGU).

| Section and field | PC32 symbol | Addend | Symbol VA |
| --- | --- | --- | --- |
| `.text.target_fn` +0x14 | `.rodata.target_fn` | -4 | `0x5e99dc` |
| `.text.target_fn` +0x11d | `.rodata.target_fn` | 64 | `0x5e99dc` |
| `.text.target_fn` +0x26b | `.rodata.target_fn` | 128 | `0x5e99dc` |
| `.rodata.target_fn` +4i (i = 0..48) | `.text.target_fn` | subtable target + 4i | `0x22e0b30` |
| `.eh_frame` +0x20 | `.text.target_fn` | 0 | `0x22e0b30` |

| Input | SHA-256 |
| --- | --- |
| Node #115 | `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` |
| Raw rustc function | `287fab0013fdceaf82b6da9847f2dd7a5fe58181260aecb94e4a30646ba1083b` |
| Target and placed function | `ab43b9f5637e04cd1147337a5e3c94cc9b019a92ef2ad6e668369a8b3def19e9` |
| Target and placed jump table(s) | `a3dab18fa5f48de30cf34e138f45f5c0e1b6869942a211d66ac6e7291f07747d` |

## Offline reproduction

Run from this directory with Bash, GNU utilities, Python 3.10+ and a system linker.
[check.sh](check.sh) uses plain `rustc 1.95.0 (59807616e 2026-04-14)` with
`--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16`
(no `layout.py`, no inline assembly).

```sh
sha256sum -c MANIFEST.sha256
python3 replay.py verify /tmp/neon_758_hl/hl-node
```
