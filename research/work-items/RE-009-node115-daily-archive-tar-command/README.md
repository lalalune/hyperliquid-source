# RE-009: Daily EVM archive tar command

Target: Linux x86-64 node #115,
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `e1a6cc9d0d4ea8036c929ef5d640857e99dff502`. Addresses are ELF VAs.

The previous ABCI helper treated a regular `TAR_COMPLETE` file alongside the
output as the skip condition. It accepted only one member, had no exclusion,
and did not distinguish staging and publication destinations. Node #115
instead checks whether the **final tar** is a regular file, and uses
`TAR_COMPLETE` as an exclusion basename inside checkpoint rows.

| Observation | Native binding |
|---|---|
| No selected rows bypass format and command | Count test at `0x38c4376`, zero branch `0x38c4379 -> 0x38c4622`. |
| Existing final tar suppresses command | Format record `0x438f1b` contains `/data/daily_evm_checkpoints/` and `.tar`. Final path passes through `0x38c44b5 -> [0x64e0950] -> 0x1500d20`; mode mask and comparison are `0xf000` and `0x8000` at `0x1500dda..0x1500deb`. Only the false branch reaches `0x38c4755`. |
| Real member root and all selected rows | `0x38c4772` uses `{}/checkpoint` with the supplied DB home; `0x38c4819 -> 0x37c0160` projects selected heights to decimal strings (credited #2909). |
| Exact option and ordering | `0x38c4838` selects the slice record `0x646e830 -> 0x7a1497`, length 12 (`TAR_COMPLETE`). At `0x38c4850` the format pieces at `0x44ca79` are `--exclude="**/{}` followed by the closing quote. The 6 prefix slots at `0x38c48a3..0x38c4985` are `tar`, exclusion, `-C`, member root, `-cf`, and the temporary archive. |
| Prefix precedes the ordered tail; quotes are shell syntax | `0x3d71a60` copies the six 16-byte slices first (`0x3d71bf1..`), then projects the remaining 24-byte rows at +8 with the paired and odd-row paths at `0x3d71d30` and `0x3d71d68`. The output goes to the previously characterized space-join `0x15b0450` at `0x38c49be` and the `/bin/sh -c` wrapper `0x1535fd0` at `0x38c4a1a`. |

Source uses direct `Command` arguments with no shell: the effective
pattern contains no quotes. For normal native path spellings and exact
decimal member names, this is the same argument list; arbitrary shell
tokenization of paths is not reproduced. Selection, filename planning,
launch/status handling, final publication, cleanup, and whole-archive byte
identity are not claimed. The archive builder has no production call site on
this base: it is a bounded offline interface, supplied with DB home, ordered
selected rows and separately chosen temporary/final paths.

## Overlap and prerequisite check

GitHub open and closed searches for archive titles, `TAR_COMPLETE`,
`0x38c4850`, and `0x3d71a60` found no open duplicate. Closed adjacent
work: [#2909](https://github.com/lalalune/hyperliquid-source/pull/2909)
establishes member selection and decimal projection;
[#7094](https://github.com/lalalune/hyperliquid-source/pull/7094)
separately covers name/path planning and final-file admission, but not the
effective tar option, staging argument or ordered argv construction. Its
separate planning crate is absent on this base. The final-file check here is
credited overlap needed to remove the wrong source skip condition.
[#7658](https://github.com/lalalune/hyperliquid-source/pull/7658)
covers post-tar disposition, not pre-tar argument construction.
[#1120](https://github.com/lalalune/hyperliquid-source/pull/1120)
observed a six-slot prefix and opaque formatter result in an older release,
but did not establish effective argv or filtering.
The [line count packet](../RE-008-replica-cmds-line-count-115/README.md)
credits prior space-join and analogous shell evidence. Search indexing is
not exhaustive. No project progress gate changes.

## Reproduction

```sh
python3 -B research/work-items/RE-009-node115-daily-archive-tar-command/verify.py
python3 -B research/work-items/RE-009-node115-daily-archive-tar-command/reference.py /absolute/path/to/gtar
cargo test --locked --offline --manifest-path src/node115-abci/Cargo.toml
cargo test --locked --offline --release --manifest-path src/node115-abci/Cargo.toml --test integration daily_evm_archive_
```

The static verifier authenticates the pinned image and instruction windows
with ELF section and FDE checks. The independent host tar experiment runs on
synthetic checkpoint directories. Both tested versions exclude exact markers,
preserve marker-like siblings and legitimate data, and include both ordered
members. Old single-member/no-filter behavior and passing literal quotes
as argv (rather than treating them as shell syntax) both fail the material
archive membership comparison. No captured program or instructions ran.
