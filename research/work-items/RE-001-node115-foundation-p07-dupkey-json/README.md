# RE-001 node #115: SeqMap duplicate-key visitors whose IndexMap::hash stays out of line (foundation-p07, #3906)

Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis and compilation only; nothing from the node is executed.

## Result

Nine complete `.eh_frame` functions of #115 (8,567 bytes, 7,605 raw-equal before relocation) equal post-ThinLTO bodies of
`Pairs::visit_seq`, the visitor of the duplicate-rejecting map `SeqMap<K, V>` (an `IndexMap` read from a sequence of
pairs; a repeated key fails with `duplicate key`). Every byte outside the recorded relocation fields is equal (TLS
`GOTTPOFF` fields of `RandomState::new()` compared with the psABI IE-to-LE relaxation), and two independent builds give the
same bodies (offline.log). All nine were unregistered on main 1d2ebfad99 when the census ran.

| Start | Bytes | Harness instantiation (K, V), reader |
|---|---:|---|
| 0x2b4e850 | 970 | Address, NonceSetDe; serde_json StrRead |
| 0x46ffae0 | 894 | Outcome, OutcomeSpec; serde_json StrRead |
| 0x47001b0 | 1,001 | SettledQuestion, SettledQuestionSpec; serde_json StrRead |
| 0x4700c60 | 964 | SettledOutcome, SettledOutcomeSpec; serde_json StrRead |
| 0x4706d40 | 1,028 | User, Vec<SubAccount>; serde_json StrRead |
| 0x4707150 | 702 | Cloid, Oid; serde_json StrRead |
| 0x4707820 | 970 | Address, NonceSetDe; serde_json StrRead (same body as 0x2b4e850) |
| 0x47099c0 | 1,010 | User, UserData; serde_json StrRead |
| 0x4710a80 | 1,028 | User, Vec<ExtraAgent>; serde_json StrRead |

The (K, V) names are the harness types (clean-room layouts copied from the foundation-p05 packet
RE-001-node115-foundation-seqmap-json-visitors); the shard labels name only the visitor shape. Callers in #115 agree with
three of them: 0x4707150 is reached from deserialize_seq 0x3fbeaf0, whose caller 0x3ff0fb0 reads the fields
`oid_to_cloid` / `cloid_to_oid` (UserCloidTracker); 0x47099c0 from 0x3fd0980, caller 0x3fda730 reads `user_to_data`
(OpenOrderTracker); 0x4706d40 from 0x3fd02a0, caller 0x401c770 reads `user_to_sub_accounts` / `sub_account_to_master`.

## What made them match

* Observation: these #115 visitors inline `IndexMap::insert` but call `IndexMap::hash` (for example 0x47175b0 from
  0x4707150) and `insert_full` out of line. The p05 harness (library-crate JSON readers) inlined the hash into the
  visitor for these key types and kept insert out of line, so these bodies were 0.80-0.95 similar and not equal.
* Inference: LLVM inlines the hash because it is the only caller in its unit. In the node the same map is also
  looked up elsewhere.
* Change (a build device, not a claim about where the node looks these maps up): new module `harness/l/src/lookups.rs`
  with one never-inlined function per SeqMap (K, V) pair that calls `get`, `contains_key`, `get_index_of` and `swap_remove`.
  Everything else is the p05 harness unchanged (16 codegen units, serde_json 1.0.154, indexmap 2.7.1, hashbrown 0.15.2
  with allocator-api2, jemalloc).
* Owner: the owner table (RE-001-node115-function-owners) has only a `lead` for these extents (crate:hashbrown, from
  inlined library panic locations). They are credited to foundation like the earlier SeqMap visitor packets, because
  each one is the first-party `SeqMap` visitor with the first-party `duplicate key` literal.

## Not matched (still open)

The other 15 duplicate-key visitors on the foundation-p07 list remain near misses with this build (mnemonic similarity 0.78-0.96, offline.log): the
MessagePack instances (0x4707bf0, 0x47027b0, 0x46fc760, 0x46ff2e0, 0x46fb490, 0x4701c90, 0x470f750, 0x4710e90, 0x47068c0),
and JSON ones whose (K, V) is missing from the harness or still differs (0x46fefd0, 0x470e300, 0x470b2d0, 0x4700820,
0x470a210, 0x4704dc0).

## Replay

```sh
p=research/work-items/RE-001-node115-foundation-p07-dupkey-json
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" work/p07-dupkey
python3 "$p/verify.py" --rebuild work/p07-dupkey/objects --self-test
python3 tools/run_tests.py --only tests/test_foundation_p07_dupkey_json_115.py
```
