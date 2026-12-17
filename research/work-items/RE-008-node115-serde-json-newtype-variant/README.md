# Consensus message types written through serde_json::value::Serializer (#115)

94 functions, 47,646 bytes: the serde_json map, variant and sequence writers instantiated for the consensus message types, the JSON Value drop code they call, eight consensus Serialize impls and one info request enum.

| component | kind | functions | bytes |
| --- | --- | ---: | ---: |
| consensus | first party | 8 | 2723 |
| foundation | rust-alloc | 1 | 212 |
| foundation | rust-core | 31 | 11416 |
| foundation | vendored-crates | 53 | 32613 |
| info-api | first party | 1 | 682 |


79 of these functions (41,553 bytes) are registered from this packet. The other 15 (6,093 bytes) were registered by other packets first and are checked here only because the new ones call them or share their shape: `0x16b9370`, `0x1726490`, `0x1dacba0`, `0x26ae950`, `0x26eb5e0`, `0x277e8c0`, `0x2df7c40`, `0x4873760`, `0x4df4ca0`, `0x4f32d70`, `0x50f0750`, `0x525be70`, `0x56329b0`, `0x57e1bb0`, `0x5b0d350`.

First-party functions:

- `0x273f3b0` (682 B) info request enum, tag type, {referrerStates, l4Snapshots {includeUsers, includeTriggerOrders, coin, includeL4Details}}: derived Serialize for serde_json::value::Serializer
- `0x4d522c0` (354 B) <Hardfork as serde::Serialize>::serialize for serde_json::value::Serializer
- `0x4ec89e0` (100 B) MsgConcise::serialize for the serde_json RawValueEmitter (each of the 7 variants returns the invalid raw value error)
- `0x4faeb90` (354 B) consensus struct {n, last_block_hash}: derived Serialize for serde_json::value::Serializer
- `0x4faee20` (351 B) <RpcRequest as serde::Serialize>::serialize for serde_json::value::Serializer
- `0x5b2b5e0` (354 B) <HeartbeatSnapshot as serde::Serialize>::serialize for serde_json::value::Serializer
- `0x5b2b750` (447 B) <Heartbeat as serde::Serialize>::serialize for serde_json::value::Serializer
- `0x5b2b910` (409 B) <HeartbeatAck as serde::Serialize>::serialize for serde_json::value::Serializer
- `0x5b2bab0` (354 B) <HorizonStatus as serde::Serialize>::serialize for serde_json::value::Serializer

## What is compared

`harness/` is a cargo project (rustc 1.95.0, opt-level 3, thin LTO, overflow checks, vendored crates only). `verify.py` builds it offline and accepts a target only when a harness function has the same length, equal bytes outside its relocation fields, and every relocation field refers to the same thing on both sides. A callee must itself be equal under that rule, or be listed in `targets.json` with a reason (below). Strings, constants, panic locations and jump table entries are compared by content; one vtable is compared by size and alignment only, and std callees of 64 bytes or more are accepted on their equal body without following their own destinations. No value is copied from #115 into the archived bodies: their relocation fields are zero.

Generic instances are attributed to the crate that owns the generic code (dependency), also when the type parameter is a consensus type.

The harness is built with 8, 10 and 4 codegen units. #115 holds several copies of the same drop and insert functions with different inlining; the unit count changes which form the harness emits. It is a way to reproduce the forms, not a claim about the #115 build settings. Each record names its build.

## Findings

- Field names, order and offsets of LogBlock, Qc, Tc, Vote, Timeout, ClientBlock, Heartbeat, HeartbeatAck, HorizonStatus, EpochStakes, ValidatorStakes, RoundJail and the round state were read from the derive bodies. Type names and the ConsensusError variant subset are ours.
- `horizon_status` is {horizon_margin: i64, n_queries_beyond_horizon: u64}. `snapshot` is an Option of {validator_set_snapshot, validator_to_last_heard_round}.
- `jailed_validators` is Option<BTreeSet<address>>. The validator maps are a ring or a tree behind one capacity niche and are written as a sequence of pairs.
- The info request is an enum tagged by `type`: referrerStates, or l4Snapshots with includeUsers, includeTriggerOrders, optional coin, and includeL4Details omitted when false.
- indexmap is 2.10.0: #115 panic locations map/core.rs 344:56 and 527:19 exist in that release only (2.5.0 to 2.11.0 checked). 2.7.1 gives equal bytes but line 347.
- hashbrown 0.15.2 has the `allocator-api2` feature on; without it the Map and Vec drops differ.

## Not matched

- `0x51123f0` and `0x51120f0` (759 B each), serialize_field for the two map types: the harness gives 770 B. Five spellings of the iterator hand-over were tried.
- `0x26ec100` (429 B), serialize_field for bool: the harness gives 431 B.
- The consensus error enum `0x5a758f0` (5,904 B) is modelled only as far as its payload writers need.

## Callees accepted by identity, not by equal body

- `0x162a760`: registered window names the same symbol: chrono 0.4.38
- `0x1680bd0`: registered window names the same symbol
- `0x2309610`: registered window: drop_in_place::<serde_json::Value>, another unit
- `0x23243d0`: unregistered 427-byte loop over 104-byte buckets that frees the String key and matches the six Value tags: the same Vec<Bucket<String, Value>> drop with more inlining
- `0x26ec100`: unregistered 429-byte serialize_field::<bool>: copies the key, stores Value::Bool through insert_full; it loads the bool before the key allocation, the harness copy (431 B) after it
- `0x2b6cb40`: registered window: indexmap insert_full for String keys, another indexmap build
- `0x4e50b60`: registered window: drop_in_place::<serde_json::Value>, another unit
- `0x4ec87d0`: registered window: derive for {round, high_qc_round, hardfork, validator_to_attested_round}
- `0x4ec8c00`: registered window: LogBlock::serialize
- `0x4ec9970`: registered window: derive for {validator, round, hardfork, high_qc_round}
- `0x4ec9b90`: registered window: derive for {round, time, txs, proof_len, txs_len}
- `0x50a2410`: unregistered 326-byte body that formats four u8 values with serde_core format_u8 into a dotted buffer: Ipv4Addr::serialize; the harness copy differs in inlining
- `0x51123f0`: unregistered 759-byte serialize_field::<L1Map<Address, Round>>: same key copy, same ring/tree iterator and the bound collect_seq 0x502a5f0; the harness copy (770 B) stores the iterator fields earlier
- `0x595f490`: registered window: ConsensusEpochStakes::serialize, same two fields {stakes, jailed_validators}; the registered copy has SerializeMap drop inlined
- `0x595f650`: registered window: ConsensusVotePayload::serialize
- `0x5a758f0`: unregistered 5904-byte derive for the consensus enum Error, read from its variant strings; the model enum has only some variants
- `0x5c50c10`: registered window names the same symbol: serde_json (1.0.154) _ZN10serde_json2de10from_trait17h1adf8a
- `0x6350210`: registered window names the same symbol
- `0x6355830`: registered window: tikv-jemalloc
- `0x63577f0`: registered window: tikv-jemalloc
- `0x635a7a0`: unregistered 7975-byte body directly after _rjem_rallocx with the null/size checks of jemalloc.c realloc; the local C compiler inlines differently
- `0x635de30`: registered window: tikv-jemalloc

## Run

`python3 verify.py` rebuilds and checks the records; `--two-builds` builds twice per setting and compares; `--write` rewrites records.json and bodies.bin. Nothing captured is executed and the harness binary is not run.
