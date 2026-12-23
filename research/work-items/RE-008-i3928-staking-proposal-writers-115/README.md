# RE-008 / 3928 · Staking Proposal writers for owned and named MessagePack buffers

Linux x86-64 node 115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result

Two complete node 115 FDEs are reproduced from source. Every byte outside the relocation fields is equal
(`rebuild.py` replay, `offline.log`):

| Window | Bytes | Raw-equal before linking | Instance |
| --- | ---: | ---: | --- |
| `0x4d97d30..0x4d981aa` | 1146 | 1087 | `Proposal::serialize` for `rmp_serde::Serializer<Vec<u8>>::with_struct_map()` (config byte +0x1b) |
| `0x4d98410..0x4d98712` | 770 | 705 | `Proposal::serialize` for `rmp_serde::to_vec_named` (calls `write_map_len`) |

Both are registered as `staking` in `research/byte-windows/staking-proposal-writers.json` (1,916 B, new windows).
`0x4d98410` was not on my part list; it is the same writer for the other serializer type.

## Source changes against RE-008-node115-staking-record-writers

The harness is a copy of the record-writers harness (MIT) with these changes, each forced by a target call:

* `Proposal.proposer` is `primitive_types::H160` (impl-serde 0.4.0): the target calls its `Serialize` at 0x537f780 / 0x537f700.
* `Proposal.end` is a newtype named `Time` over the real chrono 0.4.38 `NaiveDateTime`: the target calls
  `serialize_newtype_struct` out of line (0x5307170 / 0x5307510) with the name `Time` (length 4) passed in registers.
  With the record-writers stand-in `NaiveDateTime` (12 B, `collect_str`) that call is inlined.
* `inline` attributes on both `L1Map::iter` and `L1Map::serialize`, and a second user of the vote map writer
  (`VotesOnly`): the target inlines the map dispatch but calls `collect_seq` (0x52c2480 / 0x52eb390) and
  `VecDeque::iter` (0x5800fb0) out of line.

`VotesOnly` is a build device (a second caller), not a claim about a node type.

## Scratch probe sizes

Owned-buffer Proposal writer in a scratch build of the same harness (cargo 1.95.0, 16 units), from `nm -S`
(listed in `build.log`; not replayed by the packet):

| Variant | Size |
| --- | ---: |
| record-writers harness unchanged | 982 |
| + primitive-types proposer + `VotesOnly` | 943 (`L1Map::serialize` out of line) |
| + inline on `L1Map::serialize` | 1035 (`L1Map::iter` out of line) |
| + inline on `L1Map::iter` | 1159 (stand-in time: newtype call inlined) |
| + real chrono `Time` | 1146, equal to 0x4d97d30 |

## Not claimed

`0x3c322c0` (1171 B) is a third Proposal writer instance that this harness does not reproduce. Callers, the
crate graph and unwind records are not claimed. Field names other than the written keys are descriptive.

## Reproduce

```sh
python3 research/work-items/RE-008-i3928-staking-proposal-writers-115/rebuild.py
python3 research/work-items/RE-008-i3928-staking-proposal-writers-115/rebuild.py --build DIR
```

The first command replays the records (its output equals `offline.log`); the second rebuilds into a new DIR.
The build links the repository at `/tmp/node115-re008-staking-proposal-writers` because cargo hashes path
dependency locations into symbol names (same device as the record-writers packet).
