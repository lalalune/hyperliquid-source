# RE-010 — Bridge2 state serde field-name dispatcher at `0x28618e0`

**0/2307 differing bytes** on Linux x86-64 node #115 after placing 2
ELF `R_X86_64_PC32` relocation field(s) in the function. The raw `rustc`
function differs in 8/2307 bytes before placement.
The jump-table block at `0x5f7ca4` (`0x5f7ca4` (32 slots, len 1..=32); `0x5f7d24` (14 slots, inner subtable 1)) matches
**0/184 differing bytes** across all 46 slots after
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
| `EthIdToDepositVotes` | `eth_id_to_deposit_votes` | 9, 0 |
| `FinishedDepositsData` | `finished_deposits_data` | 9, 1 |
| `Dvp` | `dvp` | 9, 2 |
| `Dvpd` | `dvpd` | 9, 3 |
| `Dvs` | `dvs` | 9, 4 |
| `Lfd` | `lfd` | 9, 5 |
| `WithdrawalSignatures` | `withdrawal_signatures` | 9, 6 |
| `WithdrawalFinalizedVotes` | `withdrawal_finalized_votes` | 9, 7 |
| `FinishedWithdrawalToTime` | `finished_withdrawal_to_time` | 9, 8 |
| `ValidatorSetSignatures` | `validator_set_signatures` | 9, 9 |
| `ValidatorSetFinalizedVotes` | `validator_set_finalized_votes` | 9, 10 |
| `Bal` | `bal` | 9, 11 |
| `LastPrunedDepositBlockNumber` | `last_pruned_deposit_block_number` | 9, 12 |
| `Oaw` | `oaw` | 9, 13 |
| `R` | `r` | 9, 14 |
| `Ignore` (default) | any other input | 9, 15 |

The [tests](src/tests.rs) verify every accepted name and alias, tag/offset layout,
empty through one-past-max lengths, exhaustive single-byte substitutions,
all proper prefixes and suffixes, delimited subslices, case/whitespace rejection,
and long padded inputs whose low length bytes match a valid name.

## Frame and RELA verification

[compare.py](compare.py) follows `.eh_frame_hdr+0x3e7e4` to
`.eh_frame+0xbbd34`. The FDE covers `[0x28618e0, 0x28621e3)`,
matching the 24-byte `zR` CIE and empty augmentation (no LSDA, no
`.gcc_except_table` in the target CGU).

| Section and field | PC32 symbol | Addend | Symbol VA |
| --- | --- | --- | --- |
| `.text.target_fn` +0x13 | `.rodata.target_fn` | -4 | `0x5f7ca4` |
| `.text.target_fn` +0x460 | `.rodata.target_fn` | 124 | `0x5f7ca4` |
| `.rodata.target_fn` +4i (i = 0..45) | `.text.target_fn` | subtable target + 4i | `0x28618e0` |
| `.eh_frame` +0x20 | `.text.target_fn` | 0 | `0x28618e0` |

| Input | SHA-256 |
| --- | --- |
| Node #115 | `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` |
| Raw rustc function | `d19f9c8c312633ef286bd83228ab2eed9b4df90f9c32e52f9e95e8ba5b52989e` |
| Target and placed function | `f6f26c60d73cdf13872a81e54e086ea83bdb90ae1d6a25855aed6976e0892db6` |
| Target and placed jump table(s) | `a2bdb80d958a4fff60ce26102d73c08326ca9cbabde46e72dd08ddf009cc14b6` |

## Offline reproduction

Run from this directory with Bash, GNU utilities, Python 3.10+ and a system linker.
[check.sh](check.sh) uses plain `rustc 1.95.0 (59807616e 2026-04-14)` with
`--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16`
(no `layout.py`, no inline assembly).

```sh
sha256sum -c MANIFEST.sha256
python3 replay.py verify /tmp/neon_758_hl/hl-node
```
