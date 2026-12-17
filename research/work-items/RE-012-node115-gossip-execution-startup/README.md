# RE-012 | Build NV execution state from the initial checkpoint

Target Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3` with the working files
in [validation.txt](validation.txt). This extends node-runtime's
peer_sync/execution.rs, home_node.rs and tests/nv_execution/publisher.rs.
The [loader handoff](../RE-017-abci-loader-handoff-115/README.md)
identified the 144-byte result. The [publisher](../RE-012-node115-gossip-replay-state/README.md)
uses the completed histories at 0x2cc23c9. This question covers the values
constructed at 0x2cc18f5 and their use as initial publication bounds.

## Field reconstruction

0x2cbfd10 takes destination in RDI and the address of a checkpoint pointer
in RSI. Let S be the pointed-to state. All offsets here are hex. The final
copy at 0x2cbffd1 moves 0x90 bytes from stack +0x50. Offsets below are
relative to that result.

| Offset | Source and observed transformation |
| --- | --- |
| +00 | Stake history initially empty, then merged by 0x5ad0110 at 0x2cbffa5. |
| +20 | Stake base from S+20. |
| +28 | Jailed history initially empty, then merged by 0x5acfd40 at 0x2cbff8b. |
| +48 | Jailed base from the same S+20. |
| +50, +58 | Certificate pair copied from S+18, S+20 respectively. |
| +60 | Start at S+20. Compare the projected execution word (S+30) as unsigned at 0x2cbffb2 and keep the greater. |
| +68 | Warning count starts at zero. |
| +70 | Ordered set of distinct resolved signers. |
| +88 | Exact bits from 0x458800 indexed by S+b9a, scale 8. |

The call at 0x2cbff63 passes disabled bounds and an inactive optional
selector to [0x2af6580](../RE-008-node115-execution-history-producer/README.md).
It scans all live rows backward. Keys at round zero survive. A zero word
at stake payload +28 omits the row. The two
[merge functions](../RE-012-node115-gossip-nv-execution/README.md)
keep the first projected payload for each round and evict smallest rounds
until at most 30 remain. In a deliberately duplicated flat history the
last eligible input wins. Rust shares the reverse scan with the bounded
post-apply path using an explicit absence of cutoffs during initialization.

## Additional membership and initial fraction

| Raw tag | Ready global | Resolved source keys | Bits at +88 |
| --- | --- | ---: | --- |
| 0 | invalid chain diagnostic | — | unused |
| 1 | 0x64fdb50 | 4 | 0x0000000000000000 |
| 2 | 0x64fdb70 | 4 | 0x3f50624dd2f1a9fc |
| 3 | 0x64fdb90 | 5 | 0x3fe3333333333333 |

The Rust names follow the [chain codec](../RE-015-chain-codec-115/README.md)
and [home-node state projection](../RE-012-node115-home-node-policy/README.md).
The raw tags are the observed inputs. Their use for Sandbox, Testnet and
Mainnet assumes the same enum encoding in the loaded state. The fractional
values are local context inputs. Other consumers may transform them.

For tag 3, 0x2cbfd74 selects the special global. The
[prior handoff](../RE-001-node115-tag3-consumer-handoff/README.md)
identified the extra wrapper. Interpreting 0x46e7ec0 from the ready
four-key descriptor through 0x391c6a0 and 0x451de70 yields the original
four keys and `66be52ec79f829cc88e5778a255e2cb9492798fd` in sorted order.
The additional key uses 16 bytes at 0x7db8d2 and a four-byte immediate.
The initial home-node check retains the four-key selection. This packet
tests the fifth key alone in both contexts.

0x451d490 uses 0x3dcded0 to walk the selected keys and call 0x3ced0f0
on each. The signer map is S+d88+d0, also S+e58. Each hit supplies the
20 bytes at value +3c. A miss advances to the next key. Both the temporary
collection and its conversion at 0x22bd170 are traversed. Two hits on
one signer count once. The fifth key is a lookup key. It enters the
output only if a stored signer equals that key.

## Offline validation and remaining scope

```sh
python3 -B research/work-items/RE-012-node115-gossip-execution-startup/verify.py
cargo +1.95.0 test --offline --locked --manifest-path src/node-runtime/Cargo.toml --test nv_execution --test home_node
(cd research/work-items/RE-012-node115-gossip-execution-startup && sha256sum -c MANIFEST.sha256)
```

[Initial state fixtures](cases.jsonl) cover 137 cases including one
invalid chain, every subset of each chain's key set, repeated signers,
ring seams, leaf and internal histories, conflicting duplicate rounds,
unsigned extrema and the retention boundary. The Rust tests check 1,201
retained jailed rows, 952 retained stake rows, 283 resolved signers,
both initial cutoffs, both bases and the certificate context. The initial
base exceeds the projected execution word in 68 cases. Eight byte changes
in scratch memory alter individual results. [Records](records.json) bind
the target fields, initializer outputs, instruction bytes, visitation and
FDE hashes. Two release builds give matching Rust objects and linked test
executables with differing metadata in their library archives.

The fixture uses initialized lazy globals from the four interpreted
initializers, synthetic valid map storage, allocator and memory primitives
and a boundary for the invalid chain diagnostic. The address map is a
ring or single leaf. Its other value fields are opaque. Initially the
fixture cleared S+e58 after installing the signer map and all lookups
missed. The shared field now remains intact across both consumers.
0x4dff980 is a projection boundary returning a one-entry map and a
different validator key. The surrounding history collection, clone,
insertion, duplicate selection and eviction paths are interpreted.
Result cleanup stops at 0x2ca03a0. The raw stake projection, checkpoint
decoding, concurrency, tracing and full process launch remain separate.
No captured artifact execution or component identity claim.
