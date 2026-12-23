# RE-005 #3912: MessagePack and JSON serializers of the two vote actions

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF virtual addresses. Static comparison only; no target or built program was run.

Question: what do the tagged MessagePack and JSON serializers of `VoteGlobalAction` and
`ValidatorL1VoteAction` compile from, in the crates that start at 0x3000000 and 0x5000000?

| Address | Bytes | Function | Called from |
|---|---:|---|---|
| 0x46c3d40 | 9,877 | `VoteGlobalAction`, `to_vec_named` writer | action dispatcher 0x36b1600 |
| 0x46bae40 | 9,877 | `VoteGlobalAction`, owned `Vec<u8>` writer | action dispatcher 0x36b3f80 |
| 0x46d0470 | 5,078 | `ValidatorL1VoteAction`, `to_vec_named` writer | 0x36b1600 |
| 0x46cde00 | 5,088 | `ValidatorL1VoteAction`, owned writer | 0x36b3f80 |
| 0x50cd9b0 | 5,208 | `ValidatorL1VoteAction`, `to_vec_named` writer | action dispatcher 0x4d84400 |
| 0x41b3f80 | 320 | `serialize_entry::<str, Hip3CrossMarginTradingMode>` | tagged map of 0x46c3d40 |
| 0x41b4950 | 484 | `serialize_entry::<str, Option<Text>>` | tagged map of 0x46c3d40 |
| 0x41b7fb0 | 502 | `serialize_entry::<str, Option<Window>>` | tagged map of 0x46c3d40 |
| 0x41b8e90 | 535 | `serialize_entry::<str, Option<ValidatorL1VoteAction>>` | tagged map of 0x46c3d40 |
| 0x50d20a0 | 5,115 | `ValidatorL1VoteAction`, compact JSON | action dispatcher 0x4d89700 |
| 0x46b2340 | 1,788 | `TokenChange`, pretty JSON | vote variant `QQ`, tagged and untagged |
| 0x46acb20 | 1,727 | `SetUsdcEvmContract`, pretty JSON | vote variant `BB` |
| 0x46c6c90 | 1,877 | `SetGossipPriority`, pretty JSON | vote variant `PP` |
| 0x46af7d0 | 1,160 | `RegisterAsset`, pretty JSON | vote variant `J` |
| 0x46b10d0 | 1,107 | `GasAuctionChangeParams`, pretty JSON | 0x46c6c90 and 0x472f400 |
| 0x4718f70 | 427 | `SerializeStruct::serialize_field::<Option<Text>>`, pretty JSON | 0x46b2340 |
| 0x47325c0 | 374 | `SerializeStructVariant::serialize_field::<Option<Nz>>`, pretty JSON | `SetBole` 0x46b68e0 and `VoteGlobalAction` 0x46b9320 |
| 0x262a280 | 688 | `serialize_newtype_variant::<Title>`, compact JSON | `ValidatorL1VoteAction` serializer 0x2911730 |

Eighteen functions, 51,232 bytes. 0x50d0cc0 (5,085 bytes, the owned MessagePack copy in the last crate),
0x50cee10 (5,483 bytes, the pretty JSON copy there), 0x472f400 (1,300 bytes, the pretty field of
`GasAuctionChange`) and 0x472c910 (882 bytes, the pretty tagged variant of `Vec<Index>`) also match. They are
compared as well and are not registered here because other lanes work on them; 0x50d0cc0 is registered by
`RE-005-i3912-vote-owned-50d0cc0` and 0x50cee10 in the shard `fp-action-wire-vl1v-pretty-json`, both from these
records. `register.py` moves their offsets when the records are extracted again.

## What is compared

`replay.py` requires, for each function:

- the size of the complete FDE, and every byte outside the relocation fields (57,010 of 63,982);
- the exception table, all bytes, and the frame record after the pointers (some functions have no exception table);
- for every relocation the referent: strings by content, the jump table entry by entry, panic locations by
  file, line and column, imported functions by name;
- for every called function that all functions agree on one address within a crate: 229 callees, one
  address each. The two copies of `VoteGlobalAction` have equal bytes outside the fields; their callees tell
  them apart, and an exchange fails;
- the JSON serializers call two copies of `drop_in_place::<Content>`, 16 and 10 times each. The build has two
  copies too, and the calls must pair one to one with 0x50f0be0 and 0x5b20290.

`records.json` holds the compiled bodies, fields and callees. `offline.log` is the output for two clean builds,
which are equal.

## Corrections to the types

The source starts from `src/node115-alt-trading-action-serialize` with its types flattened into two modules.
These changes were needed for equal bytes, exception tables and callees:

- `ValidatorL1VoteAction::D` holds a type of its own around the string, not the shared text type;
- `N { s, j }` hold `Option<Unvalidated<NonZeroU64>>`; `gg.s` and `tt.r` hold `Unvalidated<NonZeroU64>`;
- `SetMarginTableIds` holds a map of text to `u32`; `SetFundingMultipliers`, `SetFundingInterestRates` and
  `SetFundingClamps` hold maps of text to text;
- the signer of `CSignerAction::VoteJail` is an address type distinct from the `CSigner` action.
- `GasAuctionChange` is `D` without a value or `E` with the parameters, and `SetGossipPriority::G::E` holds the
  same parameter type; before, `D` held the parameters and the two parameter types differed;
- `SetBole::Limits` holds `pmbm`, `ubglm` and `ubulm` as `Option` of a nonzero `u64`, not of a `u32`, and its other
  four limits as the wrapped quantity type;
- addresses and hashes are written by `impl_serde::serialize::serialize_raw` (0x3ee7590), as in primitive-types;
- `VoteGlobalAction::L` holds a set of `Asset`; variants `Q` and `nnn` hold `Option<Quantity>` and `Option<u64>`.

The shared crate is not changed: other packets pin it.

## Inferences and gaps

- Names of the wrapper types are ours. What the code shows is that they are distinct instantiations.
- Which functions share a codegen unit decides inlining and argument passing. The target does not state its
  units. `src/main.rs` and `actions/src/unit.rs` have unreferenced filler functions whose only purpose is
  to give modules the weight that leads to a matching partition. The filler and the module of `Unvalidated`,
  `Token` and `VoteGlobalAction` are chosen by search, not established. No filler is counted.
- The build for the crate at 0x3000000 uses rmp 0.8.14, which gives the 713-byte `write_map_len` of the
  target (0x3d4f6d0). With 0.8.15 the body of 0x46d0470 is the same but its exception table lacks one entry.
  The build for the crate at 0x5000000 uses rmp 0.8.15: with 0.8.14 no partition was found that inlines the
  map header into 0x50cd9b0. This does not show that the target has 0.8.15, and its 0x57ce100 differs in one test.
- The four `serialize_entry` functions are in the crate at 0x3000000 but compiled in the second build, so their
  crate placement in the reconstruction is not that of the target.
- 223 callees are compiled here, 209 with the size of the target. The others, such as `write_str`, are inlined
  differently here; `records.json` lists both sizes. Callee bodies are not credited by this packet.
- The jemalloc functions are compared by address only, through the agreement of all callers.
- `Nz` is a nonzero `u64` whose serializer is in the module of the votes. In the target it is probably the
  serializer of `core::num::NonZero` in a unit shared with that module.
- `RegisterAsset::margin_table_id` is a plain `u32` here. A `NonZeroU32` gives the same bytes; a derived wrapper
  does not.
- `MarginMode`, `MarginTableId`, `Hip3BackstopLiquidatorMode` and `RateCurve` are in the module of the other actions,
  because the target loads their values after they are inlined at link time.
- The build `json` moves the string type of `ValidatorL1VoteAction::D` out of the module of the action and adds
  two users of the string writer. Both were found by search. It uses rmp 0.8.14 and the partition of `third`.
- 0x262a280 is in the crate at 0x2000000, but is compiled in the build for the crate at 0x5000000.
- The pretty JSON copies in the crate at 0x3000000 do not match: 0x46d1dd0 (5,480 bytes) has two result slots
  where the closest build has one. For 0x46bd4e0 (7,861 bytes) the closest build has 7,864 bytes and 1,734 of 1,757
  instructions in common; which callees return a value differs. `SetBole` 0x46b68e0 (2,683) has 2,673 bytes here.

## Reproduce

```sh
P=research/work-items/RE-005-node115-vote-msgpack-serializers
bash $P/build.sh work/vote-a
bash $P/build.sh work/vote-b
python3 -B $P/replay.py work/vote-a work/vote-b | diff $P/offline.log -
python3 -B $P/replay.py
python3 tools/run_tests.py --only tests/test_vote_msgpack_serializers_115.py
(cd $P && sha256sum -c MANIFEST.sha256)
```

Tools: rustc 1.95.0 (ThinLTO, four codegen units, overflow checks), pyelftools, GNU c++filt. All crates are vendored
in this repository. The controls in the test change every seventh byte outside the fields, move each operand,
change the exception table and the frame record, and exchange the
two copies of each action and the copies of `drop_in_place`.
