RE-002-node115-part-vendored-crates-14-info-views
=================================================

Three node #115 functions on the vendored-crates part 14 list (issue #11389). Each is the serde
`Serializer::collect_seq` loop that writes an info-api `L1Map` as `[[key, value],...]` with serde_json's compact
formatter. They are upstream serde code (dependency vendored-crates) instantiated over info-api types and
are attributed to info-api.

| Target | Bytes | Map | Reached from (registered elsewhere, not credited here) |
| --- | ---: | --- | --- |
| 0x2ead7e0 | 2,797 | `L1Map<OutcomeSubDeployerActionVariant, BTreeSet<User>>` | serialize_entry 0x2ec5180, PerpDexDeployer writer 0x2f16170 (call 0x2f1623d) |
| 0x2eafcb0 | 2,797 | `L1Map<Hip3DeployActionVariant, BTreeSet<User>>` | serialize_entry 0x2ebfaf0, field wrapper 0x2f16080, PerpDexMetaApi writer 0x2f151b0 (call 0x2f15301) |
| 0x2eb29b0 | 2,749 | `L1Map<u64, TwapState>` (WebData2 `twapStates`) | serialize_entry 0x2ebe9d0 (RE-002-node115-part-vendored-crates-14-twap-states) |

Callees in node #115: the key writers 0x2eded10 (OutcomeSubDeployerActionVariant), 0x2edf260 (the HIP-3 deploy
action variant, 23 names) and 0x2eac1f0 (u64); the values go to `BTreeSet<User>::serialize` 0x2eca450 (called
from both sub-deployer loops and from the MultiSigSigners entry 0x2ebe440) and to the TWAP state writer 0x2ed8740.

What decided the match
- The views are compiled in their own crate (`v`, `trading_state_views`, source `views.rs`, manifest
  `views.Cargo.toml`) that depends on the trading-state encoder library, as the info-api code is a crate of its
  own in the node. Declared in the encoder library itself (RE-002-node115-part-vendored-crates-14-twap-states
  and a scratch run for the sub-deployer maps, see the notes in that README), the same loops compile with
  `BTreeSet<User>::serialize` inlined into a call of a shared `collect_seq`, the u64 key writer inlined, and an
  unrolled B-tree descent. In the separate crate they compile to the target bodies.
- `Hip3DeployActionVariant` (15 unit variants and `Star(StarAction)` with 8) is taken from
  RE-001-i3920-hip3-check-and-subdeployers/subdeployers.rs, serialized in camelCase with `hip3Star` for `Star`.
  `TwapStateView` is the 120-byte model of the twap-states packet. `MultiSigView` gives `BTreeSet<User>` the
  third user it has in node #115. Field types other than the sizes are stand-ins; the key and value writers are
  separate calls and are not part of these windows.
- Base library: the trading-state encoder library with the edits of RE-002-node115-part-vendored-crates-14-reserve-rmp
  and two edits that undo upstream harness change 891efa0788; 16 codegen units.

Observations (offline.log)
- Control, `--plain` (control edits only, no views crate): 0 of 3 match.
- `--rebuild DIR --write` and `--rebuild DIR`: 3 of 3 match, and the rebuilt bodies equal the stored ones.
- `python3 packet.py`: 3 functions, 8,343 bytes, 8,122 raw-equal; every byte outside the relocation fields is
  equal; 3 of 3 negative controls rejected. The two sub-deployer loops compile to the same bytes from two
  instances (Outcome and HIP-3 key), so bodies.bin holds 2 bodies; `expect_type` in plan.json makes each target
  take the instance whose key writer is its own, and the window of 0x2eafcb0 says that it reuses the stored body.
- Callee sizes: 32 equal, 9 different (records.json `callee_sizes_differ`): the key writers
  (OutcomeSubDeployerActionVariant 122 vs 480, Hip3DeployActionVariant 755 vs 1,815), `BTreeSet<User>::serialize`
  (1,096 vs 1,215) and the TWAP state writer (654 vs 677). Those callees are other functions; their models here
  are stand-ins and they are not claimed.
- `--shard` (last entry): the ownership label was edited after the rebuild runs and the shard rewritten from the
  same records.json.

Limits
- Relocation fields are recorded from node #115, not linked.
