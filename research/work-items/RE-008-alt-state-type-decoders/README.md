# RE-008 state type decoders: serde decoders of named node #115 types

Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

`types.tsv` lists 31 types and the 123 #115 functions attributed to their decoders. This packet rebuilds
those decoders from independently written type definitions with `#[derive(Deserialize)]` and compares each
with its complete #115 unwind range.

## Result

| Type | Component | Windows | Bytes | Raw-equal |
| --- | --- | ---: | ---: | ---: |
| `VisorMetadata` | node-runtime | 2 of 2 | 832 | 750 |
| `PublisherBinaryMetadata` | node-runtime | 2 of 2 | 1,118 | 1,007 |
| `NodeMetadata` | node-runtime | 2 of 2 | 1,120 | 1,008 |
| `HotfixMetadata` | node-runtime | 2 of 2 | 1,788 | 1,674 |
| `IndexedArtifactSerde` | node-runtime | 1 of 2 | 526 | 470 |
| `HotfixArgs` | node-runtime | 2 of 2 | 3,192 | 2,957 |
| `NodeArtifact` | node-runtime | 1 of 2 | 986 | 881 |
| `JsonRpcError` | evm-rpc | 1 of 1 | 2,706 | 2,511 |
| `FileSnapshotRequest` | storage | 1 of 1 | 4,576 | 4,253 |
| `BugAlertAck` | node-runtime | 2 of 3 | 6,136 | 5,711 |
| `LtHashes` | evm | 3 of 3 | 9,398 | 8,752 |
| `SystemTxWire` | evm | 1 of 2 | 9,443 | 8,953 |
| `Ignore` | node-runtime | 3 of 3 | 9,721 | 9,058 |
| `LtHash` | evm | 3 of 3 | 9,829 | 9,123 |
| `MultiSigVecData` | action-wire | 1 of 2 | 10,349 | 9,820 |
| `ValidatorConfig` | consensus | 4 of 6 | 22,400 | 21,244 |
| `ColdQuorumL1Hash` | abci | 3 of 3 | 13,030 | 12,216 |
| `EvmArchiveBlock` | storage | 1 of 2 | 12,255 | 11,593 |
| `GossipConfigInner` | node-runtime | 1 of 3 | 1,176 | 1,071 |
| `SignedIndexedUpload` | node-runtime | 3 of 4 | 15,225 | 14,305 |
| `CStaking` | staking | 5 of 8 | 39,890 | 36,748 |
| `ValidatorL1VoteTracker` | staking | 8 of 8 | 38,970 | 36,347 |
| `BolePool` | exchange | 3 of 8 | 9,588 | 9,068 |
| `Staking` | staking | 3 of 8 | 5,808 | 5,285 |
| `L1ToEvmErc20Transfer` | evm | 6 of 8 | 41,168 | 39,359 |
| `HyperEvm` | evm | 2 of 8 | 8,218 | 7,725 |
| **Total** | | **66** | **279,448** | **261,889** |

Types of the list without a matched decoder: `UnvalidatedString`, `InvalidRequest`, `CSignerAction`, `EvmState`, `AgentTracker`.
The windows use 45 distinct rebuilt bodies; a body is reused where #115 has copies that differ only in their callees.

`census.json` has the symbol, build, relocations and operand check counts of every window; `offline.log` has the raw
output of the commands below.

`JsonRpcError` is the node's own type, not a jsonrpsee one: #115 names it next to `struct variant JsonRpcResult::Error`,
`struct JsonRpcResponse`, the `eth_sendRawTransaction` method and the `rpc.hyperliquid.xyz/evm` URLs, so it is attributed
to evm-rpc. `InvalidRequest` is the jsonrpsee-types 0.26 record (next to `struct Request` and `a string "2.0"`).

## What the evidence proves

- Each window is one complete `.eh_frame` range of #115 and has the length of one function of the rebuilt objects.
- Outside relocated fields every byte is equal. Relocated fields are checked by what they refer to (jump tables,
  constants, called unwind ranges, relocated data) and are filled from the target; they are not counted as raw-equal
  unless they are equal.
- Each function must be the decoder of the type listed for its address, and the target must refer to a string that
  names that type or its fields. Functions without such a string are not registered.
- Field names, order, count, widths and `#[serde(default)]` of the matched types are therefore established as far as they
  affect the code. Type names inside a decoder that leave no trace in the code are inferred.

It does not prove that the node builds from these definitions, nor anything about the encoders or the users of the types.

## Layout

- `harness/artifacts`: artifact metadata records, read through `serde_json::from_value`.
- `harness/evm`: EVM state, archive block, transfers and system transactions, read through `rmp_serde`.
- `harness/state`: staking, tracker, pool, configuration and hash records, read through `rmp_serde` (default and
  `full`) and through `serde_json::from_str` (`json`). The feature `io-drop-value` adds two never-inlined generic users
  of the drop of `std::io::Error`, implemented for a `serde_json` reader type. With them rustc passes the error by
  value and inlines the drop of `ErrorCode` the way the second band of #115 JSON readers (0x40..., 0x158...) does.
- `harness/state` features `vote-tracker` and `vote-rows`: the per-validator L1 vote tracker. `vote-rows` adds a
  never-inlined generic user that turns the tree form of the tracker's `L1Map` back into rows (`into_iter().collect()`).
  With this second user of the tree iterator's drop, rustc inlines `BTreeMap::drop` into the sequence and JSON
  readers as #115 does; without it those two forms keep a call and differ.
- `harness/evm` feature `inline-defaults`: lets rustc inline `BuildBlockContext::small` and `big`, the defaults of two
  `HyperEvm` fields. Built with 32 codegen units (`evm-32`), the `HyperEvm` and `L1ToEvmErc20Transfer` sequence readers
  then keep the element visitors out of line as #115 does; with 16 units the `HyperEvm` one folds to an error return.
- `harness/misc`: bug alert records, the file snapshot request, the JSON-RPC response of the node's EVM RPC client and
  the jsonrpsee `InvalidRequest`, one feature per group. `misc-alerts-4` is the `alerts` build with 4 codegen units.
- `harness/state/serde_bytes`: the `src/`, `Cargo.toml` and license files of serde_bytes 0.11.19 as published on
  crates.io (crate SHA-256 `a5d440709e79d88e51ac01c4b72fc6cb7314017bb7da9eeff678aa94c10e3ea8`), unmodified, MIT or
  Apache-2.0; no other copy is vendored in the repository.
- `build.sh`: the offline build. `census.py`: comparison, registration and recheck. `extras.py`: the second unit.

Builds use the release profile of each harness (16 codegen units, ThinLTO) unless stated; `misc-alerts-4` uses 4
and `evm-32` uses 32.
All crates come from copies vendored in this repository; the lock files contain no registry entries.
The harness crates are MIT. The target is never executed.

## Second unit: functions outside the list

The same 15 builds also reproduce #115 functions that are not decoders of the 31 listed types: library code
instantiated for these records (rmp-serde `any_inner`, serde tuple and sequence visitors, serde_json readers, B-tree
and vector code, drop glue) and a few decoders of nested records. `extras.py` registers them separately in
`research/byte-windows/alt-state-type-extras.json` (ids `alt-state-extra-`); `extras.json` and `extras.bin` hold
the windows and the bodies.

| Component | Dependency | Windows | Bytes | Raw-equal |
| --- | --- | ---: | ---: | ---: |
| action-wire | vendored-crates | 9 | 86,166 | 81,793 |
| foundation | vendored-crates | 53 | 54,268 | 50,435 |
| foundation | rust-core | 29 | 8,086 | 7,170 |
| evm | vendored-crates | 1 | 6,735 | 6,412 |
| evm | - | 2 | 799 | 712 |
| foundation | rust-alloc | 1 | 402 | 357 |
| **Total** | | **95** | **156,456** | **146,879** |

63 distinct rebuilt bodies.

- Same comparison as the first unit: equal length to a complete #115 unwind range, equal bytes outside the recorded
  relocation fields, and every relocated operand passes the operand check of `census.py` (jump tables, literals,
  called unwind ranges, relocated data). Only functions no other window covers are considered.
- A decoder of a harness record counts only if the target refers to the record's name; it is then attributed to the
  record's owner. Library code needs 128 bytes or more and is attributed to `foundation` (rust-core, rust-alloc or
  vendored-crates), or, when the visitor it inlines is a record whose name the target refers to, to that record's owner
  with dependency vendored-crates.
- The type named in a library window's label is what our build instantiated. Where #115 has several copies of one
  body that call different functions, each copy is a window of the same body (owner decision 2026-12-17); the label
  then does not establish which record the copy reads.
- The builds for this unit ran on a Linux x86-64 host with the same toolchain, `build.sh` arguments and two jobs; each
  rebuild of the 15 labels reproduces every first-unit window (`census.py --verify LABEL=...`, see `offline.log`).

## Third unit: callees of matched callers (lane C)

`callees.py` pairs #115 functions that no window covers with functions of the same builds through call sites. A
caller is a rebuilt function that already equals a complete #115 unwind range (the comparison of the first two units).
For each `call rel32` of the caller whose relocation names a function of the build, the #115 destination of the call at
the same offset is paired with that function. Only destinations in `lane-c.txt` (the coordinator's list of open lane C
functions, start and end) that no other window covers are kept. The windows are registered in
`research/byte-windows/alt-state-type-callees.json` (ids `alt-state-callee-`); `callees.json` holds the pairs, the
callers and their relocations, `callees.bin` the callee and caller bodies.

| #115 function | Bytes | Rebuilt | Owner | Our instance | Matched caller |
| --- | ---: | ---: | --- | --- | --- |
| 0x19d31c0 | 6,976 | 7,692 | risk/vendored-crates | `<rmp>::any_inner::<<book::SpotUserState as Deserialize>::deserialize::__Visitor>` | 0x18e4b30+0x514 |
| 0x30bcb40 | 9,834 | 10,281 | risk/vendored-crates | `<rmp>::any_inner::<<book::PerpUserState as Deserialize>::deserialize::__Visitor>` | 0x3314a40+0x50f |
| 0x3ef45b0 | 23,658 | 23,557 | staking/- | `<<CStaking as Deserialize>::deserialize::__Visitor as Visitor>::visit_map::<MapAccess<serde_json::read::StrRea` | 0x4004910+0xec |
| 0x48045b0 | 21,490 | 20,669 | staking/- | `<<CStaking as Deserialize>::deserialize::__Visitor as Visitor>::visit_map::<&mut MapAccess<ReadRefReader<[u8]>` | 0x49e3700+0x13e |
| 0x497abe0 | 6,976 | 7,692 | risk/vendored-crates | `<rmp>::any_inner::<<book::SpotUserState as Deserialize>::deserialize::__Visitor>` | 0x4a54140+0x514 |
| **Total** | **68,934** | | | 5 windows, 0 of equal extent | |

- The pairing shows which generic instance the #115 call site reaches: the reader, the visitor and the payload type
  of our build. It does not show that our payload type has the node's layout. All windows of this unit are extent
  mismatches, which the registry records without any aligned byte metric.
- The same pairing gave 0x1a212f0 and 0x4a426f0 (7,971 bytes) as the perpetual `UserState` reader; before this
  unit landed, RE-002-node115-config-median-user-state-readers registered both as equal-length matches of that
  reader, which agrees with the pairing. They are not registered again.
- `--verify` checks without objects that every caller body equals its #115 range outside its relocation fields, that the
  #115 call at the recorded offset lands on the window's start, and that the attribution follows from the symbol;
  with objects it re-derives every pair from a fresh build.
- Attribution: a visitor of a harness record goes to the record's owner; library code (rmp-serde `any_inner`,
  serde_json readers) that inlines such a visitor goes to that owner with dependency vendored-crates; serde_json's
  own `Value` reader goes to foundation with vendored-crates. `SpotUserState` and the perpetual `UserState` are
  attributed to risk: fp-risk places `SpotUserState::balance` in `l1/src/spot_clearinghouse/user_state.rs`.

- 0x48045b0 has the instruction stream of 0x182ac30 (the first-band CStaking map visitor, an extent mismatch of
  RE-008-staking-cstaking-map) outside rip-relative operands and call targets, so a source that matches one matches both.
  The rebuilt CStaking map visitors are 20,669 (MessagePack) and 23,557 (JSON) bytes; the frames differ from the first
  instruction (`sub rsp, 0x688` against `0x678` in the JSON form).

Payload types of the other large lane C readers, from field-name operands and their callers (no window registered):

| #115 function | Bytes | Payload | Evidence |
| --- | ---: | --- | --- |
| 0x1850600, 0x4827e70 (same shape), 0x2fd7260 | 60,709; 60,709; 62,530 | `Exchange`, MessagePack map visitor | first key `locus`, the 59 Exchange keys; callers 0x199ce60, 0x49da420, 0x32caf70 (see RE-008-fam-a-order-decoders) |
| 0x1d7f620, 0x3efb050 | 77,343; 77,663 | `Exchange`, serde_json map visitor | the same keys; callers 0x1f2bd40, 0x40908e0 |
| 0x1e26230 | 11,373 | `TransactionRequest` (alloy RPC), serde_json | callers: `StreamDeserializer<StrRead, TransactionRequest>` 0x1d6c480, eth_estimateGas 0x1e43ca0, eth_call 0x1f82690 |
| 0x1e5e8e0 | 10,490 | `BlockOverrides` (alloy RPC), serde_json | caller `<Box<BlockOverrides> as Deserialize>` 0x2b86ec0; keys number, difficulty, timestamp, gasLimit, coinbase, random, baseFee, blockHash |
| 0x2526e20, 0x462e6d0, 0x5051e60 | 3,516 | JSON-RPC response `{jsonrpc, id, result, error}` with `RawValue` | key strings |
| 0x4aeedc0 | 4,660 | a configuration record with `latency_ema_jail_threshold`, `dry_run` | caller `read_from_file::<T>` 0x50dce20 |
| 0x1bb2790 | 5,283 | a 40-byte record with `ip_to_override_index`, `enabled` | caller `read_from_file::<T>` 0x26a3930 |
| 0x17433f0 | 5,494 | EVM RPC limits (`call_time_limit`, `expensive_call_time_limit`, `max_concurrent_get_logs`, ...) | key strings; caller 0x1740070 |

## Reproduce

```sh
P=research/work-items/RE-008-alt-state-type-decoders
export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16   # as offline.log; unset gives other bodies for 0x14aaab0 (RE-012-node115-node-runtime-jump-tables)
$P/build.sh artifacts work/b/artifacts
$P/build.sh evm work/b/evm
$P/build.sh state work/b/rmp-full --features full
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=32 $P/build.sh evm work/b/evm-32 --features inline-defaults
$P/build.sh state work/b/json --features json
$P/build.sh state work/b/json-value --features json,io-drop-value
$P/build.sh state work/b/vt --features full,vote-tracker
$P/build.sh state work/b/vt-rows --features vote-rows
$P/build.sh state work/b/vt-rows-json --features json,vote-rows
$P/build.sh state work/b/vt-rows-json-value --features json,io-drop-value,vote-rows
$P/build.sh misc work/b/misc-snapshot --features snapshot
$P/build.sh misc work/b/misc-rpc --features rpc
$P/build.sh misc work/b/misc-alerts --features alerts
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=4 $P/build.sh misc work/b/misc-alerts-4 --features alerts
$P/build.sh misc work/b/misc-alerts-json --features alerts-json,io-drop-value
d=x86_64-unknown-linux-gnu/release/deps
python3 $P/census.py --verify $(for b in artifacts evm evm-32 rmp-full json json-value vt vt-rows vt-rows-json vt-rows-json-value \
  misc-snapshot misc-rpc misc-alerts misc-alerts-4 misc-alerts-json; do printf '%s=work/b/%s/%s ' $b $b $d; done)
python3 $P/census.py --verify        # saved bodies only
python3 $P/extras.py --verify $(for b in artifacts evm evm-32 rmp-full json json-value vt vt-rows vt-rows-json vt-rows-json-value \
  misc-snapshot misc-rpc misc-alerts misc-alerts-4 misc-alerts-json; do printf '%s=work/b/%s/%s ' $b $b $d; done)
python3 $P/callees.py --verify rmp-full=work/b/rmp-full/$d json-value=work/b/json-value/$d
python3 $P/callees.py --verify        # saved pairs only
python3 -m unittest tests.test_alt_state_type_decoders_115
```

## Functions that do not match yet

The three `EvmState` sequence decoders (0x183af40, 0x2fc0cd0, 0x4813180) also match here; they were already registered in
`fp-evm.json` and are not registered again. Sizes below are target versus rebuilt bytes; "equal length" means the
extents agree and only the listed instructions differ.

| Function | Target | Rebuilt | Observation |
| --- | ---: | ---: | --- |
| `IndexedArtifactSerde` 0x4e253d0 | 528 | 526 | landing pad drops a stack copy instead of the return slot; 1 to 64 codegen units give the same code |
| `NodeArtifact` 0x4e249e0 | 1,012 | 986 | second copy; same difference class |
| `UnvalidatedString` 0x17cfd40, 0x2f625f0, 0x47b85a0 | 966 | 773 | `deserialize_newtype_struct` of the nested `Unvalidated` newtypes; the target keeps one more error copy |
| `InvalidRequest` 0x1f91a70 | 1,932 | 1,880 | jsonrpsee 0.26 `InvalidRequest`; the target calls `Id::deserialize` out of line |
| `BugAlertAck` JSON 0x1596860 | 2,643 | 2,666 | two match arms in swapped block order |
| `GossipConfigInner` 0x48d0280, 0x5261d90 | 8,702 and 5,670 | 9,468 and 6,254 | the target reads the `Option<u64>` and `bool` fields through out-of-line readers that the rebuild inlines |
| `MultiSigVecData` 0x2fb79c0 | 1,149 | 1,113 | sequence form; the message-pack form 0x31fe860 matches |
| `ValidatorConfig` 0x1835d70, 0x480e170 | 658 and 686 | 339 | the target inlines the hex decoding of `Hash32` |
| `SignedIndexedUpload` 0x1573090 | 6,061 | not built | a different reader of the same record |
| `CStaking` 0x1830030, 0x2fb5e50 | 6,200 | 6,192 | sequence form; 0x48099b0 (225 bytes) is a forwarding stub not yet rebuilt |
| `Staking` 0x1989970 and copies, 0x1ea22a0, 0x408c260 | 9,999; 8,548; 8,764 | 10,087; 8,803 to 9,135 | the epoch default and the inlining of the `L1Map` drops differ between copies |
| `BolePool` 0x1b1c130 and copies, 0x1f4fd20, 0x407eed0 | 16,670; 14,338; 14,386 | 16,698; 14,793 to 15,266 | the target inlines the `BTreeMap` drops of the pool maps and calls the sequence element readers out of line |
| `AgentTracker` 0x315a860, 0x4a92560 | 13,730 | 13,730 | equal length; one `xor r14d, r14d` is scheduled three instructions earlier |
| `AgentTracker` 0x2f94e10 | 3,055 | 3,055 | equal length; `rbx` and `rbp` swap for one field after the address read |
| `AgentTracker` other copies | 3,026; 14,105; 11,662; 11,895 | 3,055; 13,730; 11,642 to 11,690 | not resolved |
| `CSignerAction` 0x2186290, 0x3ac0180, 0x218bdf0, 0x3aefe30, 0x5793fc0 | 2,742 and 3,561 | 4,365 | `VariantDeserializer::struct_variant` of one variant; the target calls the `CSigner` reader and the field visitor out of line |
| `EvmState` 0x1a1d3e0, 0x4aeb2f0 | 5,321 | 5,316 | one extra landing-pad jump for `missing_field("block_hashes")`; 0x3197450 is a 5,433-byte variant |
| `EvmArchiveBlock` 0x183e710 | 1,983 | 1,988 | the drop of `Vec<SystemTxWire>` is a call in the target |
| `SystemTxWire` 0x183ae60 | 222 | 1,153 | the rebuilt code keeps more of the inner transaction decoder in one body |
| `L1ToEvmErc20Transfer` 0x40cd750 | 6,352 | 6,361 | second-band JSON copy; the first-band copy 0x1e6cb10 matches in a JSON build of the evm harness but is registered in `fp-evm.json` |
| `HyperEvm` message form 0x18d0d90, 0x4bf7ee0, 0x33b8530 | 16,811 and 17,015 | 16,968 | not resolved; the sequence copy 0x2fc0e20 (3,804 bytes) differs from the matched 4,109-byte copies in its frame size |
| `HyperEvm` JSON 0x1e95b10, 0x4044ce0 | 14,609 and 14,515 | 14,819 | the target and the rebuild call `BuildBlockContext::small` and `big` alike; drop and element-reader calls differ |
