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
| `SystemTxWire` | evm | 1 of 2 | 9,443 | 8,953 |
| `EvmArchiveBlock` | storage | 1 of 2 | 12,255 | 11,593 |
| `L1ToEvmErc20Transfer` | evm | 4 of 8 | 36,682 | 35,023 |
| **Total** | | **18** | **67,942** | **64,316** |

Types of the list without a matched decoder: `UnvalidatedString`, `InvalidRequest`, `JsonRpcError`, `FileSnapshotRequest`, `BugAlertAck`, `LtHashes`, `Ignore`, `LtHash`, `MultiSigVecData`, `ValidatorConfig`, `ColdQuorumL1Hash`, `GossipConfigInner`, `CSignerAction`, `EvmState`, `SignedIndexedUpload`, `CStaking`, `ValidatorL1VoteTracker`, `BolePool`, `Staking`, `AgentTracker`, `HyperEvm`.
The windows use 11 distinct rebuilt bodies; a body is reused where #115 has copies that differ only in their callees.

`census.json` has the symbol, build, relocations and operand check counts of every window; `offline.log` has the raw
output of the commands below.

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
- `build.sh`: the offline build. `census.py`: comparison, registration and recheck.

All crates come from copies vendored in this repository; the lock files contain no registry entries.
The harness crates are MIT. The target is never executed.

## Reproduce

```sh
P=research/work-items/RE-008-alt-state-type-decoders
$P/build.sh artifacts work/b/artifacts
$P/build.sh evm work/b/evm
python3 $P/census.py --verify \
  artifacts=work/b/artifacts/x86_64-unknown-linux-gnu/release/deps \
  evm=work/b/evm/x86_64-unknown-linux-gnu/release/deps
python3 $P/census.py --verify        # saved bodies only
python3 -m unittest tests.test_alt_state_type_decoders_115
```

## Functions that do not match yet

The three `EvmState` sequence decoders (0x183af40, 0x2fc0cd0, 0x4813180) also match here; they were already registered in
`fp-evm.json` and are not registered again. Sizes below are target versus rebuilt bytes.

| Function | Target | Rebuilt | Observation |
| --- | ---: | ---: | --- |
| `IndexedArtifactSerde` 0x4e253d0 | 528 | 526 | landing pad drops a stack copy instead of the return slot; 1 to 64 codegen units give the same code |
| `NodeArtifact` 0x4e249e0 | 1,012 | 986 | second copy; same difference class |
| `EvmState` 0x1a1d3e0, 0x4aeb2f0 | 5,321 | 5,316 | one extra landing-pad jump for `missing_field("block_hashes")`; 0x3197450 is a 5,433-byte variant |
| `EvmArchiveBlock` 0x183e710 | 1,983 | 1,988 | the drop of `Vec<SystemTxWire>` is a call in the target |
| `SystemTxWire` 0x183ae60 | 222 | 1,153 | the rebuilt code keeps more of the inner transaction decoder in one body |
| `L1ToEvmErc20Transfer` 0x1844c50, 0x2fcb690 | 2,243 | 2,365 | `Token::visit_u8` is a call in the target |
| `HyperEvm` message form | 16,811 and 17,015 | 16,968 | sequence form 4,109 and 3,804 versus 234: `EvmState::visit_u8` is a call in the target |
