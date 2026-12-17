# RE-001 · #3917 · Bridge2 vote-tracker MessagePack serializers (relocation-qualified)

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Twenty first-party serializers under the Bridge2 state serializer 0x44d2370 are rebuilt from Rust
source. The tracker-field helpers 0x44fb690, 0x44f7b50, 0x44f78f0 and 0x44f85b0 (see
[batch 11](../RE-011-node115-bridge-identity-batch-11/)) call four `VoteTrackerInner` serializers.
All four trackers reach `UniqueKeyState` serializers through their
`collect_seq`, and one of those calls the withdrawal vote value serializer. All twenty are **relocation-qualified**, not raw-equal: every byte outside the RELA
fields is equal and every field destination is checked. 13,808 B, 20 `bridge` windows.

| Window | Extent | Bytes | RELA | Own `collect_seq` callee |
| --- | --- | ---: | ---: | --- |
| `node115-i3917-bridge-vote-tracker-ser-3683980` | 0x3683980..0x3683bc9 | 585 | 11 | 0x4186fd0 |
| `node115-i3917-bridge-vote-tracker-ser-3683bd0` | 0x3683bd0..0x3683e19 | 585 | 11 | 0x41625c0 |
| `node115-i3917-bridge-vote-tracker-ser-36842c0` | 0x36842c0..0x3684518 | 600 | 11 | 0x4160910 |
| `node115-i3917-bridge-vote-tracker-ser-3685e30` | 0x3685e30..0x3686088 | 600 | 11 | 0x41964c0 |
| `node115-i3917-bridge-vote-key-state-ser-36811f0` | 0x36811f0..0x3681466 | 630 | 12 | 0x4170970 |
| `node115-i3917-bridge-vote-key-state-ser-367ee80` | 0x367ee80..0x367f0f6 | 630 | 12 | 0x416d870 |
| `node115-i3917-bridge-vote-key-state-ser-367e750` | 0x367e750..0x367e9e8 | 664 | 14 | 0x414b670 |
| `node115-i3917-bridge-vote-key-state-ser-3680740` | 0x3680740..0x3680a06 | 710 | 13 | 0x414da30 |
| `node115-i3917-bridge-withdrawal-vote-ser-44d6240` | 0x44d6240..0x44d6372 | 306 | 9 | none |
| `node115-i3917-bridge-vote-key-state-buf-ser-3681900` | 0x3681900..0x3681cf6 | 1,014 | 12 | 0x4185510 |
| `node115-i3917-bridge-vote-key-state-buf-ser-367fc60` | 0x367fc60..0x3680086 | 1,062 | 13 | 0x4165370 |
| `node115-i3917-bridge-vote-key-state-buf-ser-367f3a0` | 0x367f3a0..0x367f82a | 1,162 | 12 | 0x417e6e0 |
| `node115-i3917-bridge-vote-key-state-buf-ser-367d400` | 0x367d400..0x367d88a | 1,162 | 12 | 0x4182200 |
| `node115-i3917-bridge-withdrawal-vote-buf-ser-44d5d30` | 0x44d5d30..0x44d5f63 | 563 | 8 | none |
| `node115-i3917-bridge-vote-tracker-hsc-ser-420ccf0` | 0x420ccf0..0x420ce28 | 312 | 8 | none |
| `node115-i3917-bridge-vote-tracker-ser-3685970` | 0x3685970..0x3685bf5 | 645 | 11 | 0x4155130 |
| `node115-i3917-bridge-vote-key-state-ser-3682ea0` | 0x3682ea0..0x3683166 | 710 | 13 | 0x4173a70 |
| `node115-i3917-bridge-user-usd-vote-ser-44d39a0` | 0x44d39a0..0x44d3ad2 | 306 | 9 | none |
| `node115-i3917-bridge-vote-key-state-buf-ser-3680340` | 0x3680340..0x3680736 | 1,014 | 12 | 0x4149360 |
| `node115-i3917-bridge-user-usd-vote-buf-ser-44d3ae0` | 0x44d3ae0..0x44d3d04 | 548 | 8 | none |

The first four landed in 5e92fc36bb, 0x36811f0 and 0x367ee80 in 561cb0b935; 0x367e750 in 556161a7fb; 0x3680740 and 0x44d6240 in 13f0e44d80; the five buffered bodies in f5bfe759ea; the user/usd tracker family (last five rows) in a83b4f4d1d; the hsc policy 0x420ccf0 by the follow-up that adds this sentence.

## Observations (target)

* Tracker bodies write a 3-entry map or array (runtime `is_named` byte at serializer +0xb), then
  the keys `name` (0x45a108), `hsc` (0x79d329) and `i` (0x79ccae). `name` is a `String` at
  +0x0, `hsc` is written as an empty array (`write_array_len` with 0: a unit struct in
  rmp-serde), and `i` is an `L1Map` at +0x18 whose `VecDeque` capacity carries the `BTreeMap`
  niche. Row strides are 0x68 (0x3683980 pair) and 0x30 (0x36842c0 pair).
* `UniqueKeyState` bodies write `qst` (0x79d323) then either `N` (0x79cfe3, tag byte at +0x20
  equal to 1) or a call to `serialize_newtype_variant` 0x41ab1d0 with `QuorumStatus`
  (0x79d311), variant 0, `Q` (0x79cfe4) and a pointer to +0x21. 0x41ab1d0 writes a 1-entry map,
  the variant name and the byte 0xc0 (nil): the vote value is `()`. Then `vts` (0x79d326), an
  `L1Map` at +0x0.
* 0x367e750 (reached from tracker 0x3683bd0 through 0x41625c0, call at 0x4162942) writes the Q payload inline:
  a 1-entry map, `Q`, then a zeroed 66-byte buffer passed with the 32 bytes at +0x21 to the GOT slot
  0x64e4d08, whose RELATIVE target 0x2eabb50 is the registered impl-serde 0.4.0 `to_hex_raw`, and the result
  to `write_str`. That is the impl-serde `H256` serializer: the vote value is a 32-byte hash.
* 0x3680740 (reached from tracker 0x3683980 through 0x4186fd0, call at 0x4187352) writes a
  1-entry map and `Q`, then calls 0x44d6240. 0x44d6240 writes a 2-entry struct with the keys
  `destination` (0x7d057d, a 20-byte value through `to_hex_raw` with a 42-byte buffer) and `usd`
  (0x7d16c8, through `write_uint` 0x3d517e0).
* The writers are called out of line: `write_map_len` 0x3d4f6d0, `write_array_len` 0x3d50270,
  `write_str` 0x41c6110, and 0x41ab1d0 (not called by 0x367e750). Each binds to the same destination in every body.
* Each body calls its own `collect_seq` instance; the eight destinations are distinct (0x44d6240 has none).
* Call chain: tracker 0x36842c0 calls 0x4160910, which calls 0x36811f0 (at 0x4160c92), which
  calls 0x4170970. Tracker 0x3685e30 calls 0x41964c0, which calls 0x367ee80 (at 0x4196842),
  which calls 0x416d870. The probe types bind the same way.
* Buffered bodies (observation). Each tracker `collect_seq` calls two `UniqueKeyState` serializers:
  the one above and a second one (0x4160910 calls 0x367f3a0 at 0x4160e1b, 0x41964c0 calls 0x367d400 at
  0x41969cb, 0x41625c0 calls 0x367fc60 at 0x4162acb, 0x4186fd0 calls 0x3681900 at 0x41874db). The
  second set reads the serializer config byte at +0x1b instead of +0xb (an owned `Vec<u8>` writer of
  24 bytes instead of `&mut Vec<u8>`), writes every marker and key inline with
  `do_reserve_and_handle` 0x43bd910 on the slow paths, and 0x3681900 calls 0x44d5d30, the same
  `destination`/`usd` struct written the same inline way. These are the `Serializer<Vec<u8>>`
  instances rmp-serde 1.3.0 uses when `collect_seq` has no exact length
  (`MaybeUnknownLengthCompound` buffers the elements in a fresh serializer). They were listed as
  "key serializers" in earlier notes; that label was wrong.
* User/usd tracker (observation). 0x3685970, called by the Bridge2 state serializer 0x44d2370, is a
  fifth tracker: `name`, then `hsc` through 0x420ccf0, which writes a 2-entry struct with the keys
  `q` (0x7c8a8e) and `i` (0x7c8a8f), each an f64 through 0x4199450; then `i` with 136-byte (0x88)
  rows and `collect_seq` 0x4155130. That `collect_seq` calls the UniqueKeyState pair 0x3682ea0
  (at 0x41554b2) and 0x3680340 (buffered, at 0x415563b). Their Q payload serializers 0x44d39a0 and
  0x44d3ae0 write a 2-entry struct with the keys `user` (a 20-byte value through `to_hex_raw`) and
  `usd` (u64). The UniqueKeyState bodies equal the withdrawal ones except for callees, and 0x44d39a0
  equals 0x44d6240 except for the key length (4 instead of 11).
* Two other CGU copies of each tracker shape are already registered under `abci` by
  [RE-009 wave 3](../RE-009-i3923-abci-struct-and-prim-serializers-wave3/) (0x28a6990,
  0x28a7a80, 0x28a81d0, 0x28a8ea0, 0x5370490, 0x5370950, 0x5371b90, 0x53735b0). They are
  called by the tracker-field helpers of the Bridge2 parents 0x291e600 and 0x5afb950, so they
  are probably bridge code too. This packet does not change them and does not reuse their source.

## Source model ([probe/](probe/))

* `#[derive(Serialize)]` on `VoteTrackerInner<P, K, V, A, B, S> { name, hsc: P, i: L1Map<K, UniqueKeyState> }`,
  `UniqueKeyState { qst: QuorumStatus<V>, vts: L1Map<V, ValueState<A, B, S>> }`,
  `QuorumStatus<V> { Q(V), N }` and `ValueState { vks: L1Map<A, S>, hvs: L1Map<B, S> }`, on
  `rmp-serde` 1.3.0 (`Serializer<&mut Vec<u8>>`). `P` is a unit struct.
* `L1Map` lives in a separate `base` crate (the target paths say `base/src/l1_map`), with
  `Serialize` written as `s.collect_seq(self.iter().map(|e| e))` over an enum iterator.
* Built as an rlib linked into a bin with thin LTO, `codegen-units = 16`, Rust 1.95.0.
* `verify.py` copies `src/node-runtime/vendor/rmp-0.8.15` and `rmp-serde-1.3.0` and marks
  `write_str`, `write_array_len`, `write_map_len`, `serialize_newtype_variant` and
  `serialize_f64` `#[inline(never)]`. This is a codegen-context control. The target calls all four out of line
  (its writers are 1,270, 713 and 713 B, with `do_reserve_and_handle` inlined into them). In a
  small probe they stay small and get inlined. The target inlines `serialize_newtype_variant` for the
  H256 value but not for `()`, so 0x367e750, 0x3680740 and 0x44d6240 come from a second build (`probe_inline_newtype`) with that
  one patch left out. The five buffered bodies come from the build with none of these patches
  (`control_inlined_writers`, the negative control of the other nine): the target inlines the writers
  into the owned-`Vec` instances, and the patched build (`control_outlined_writers` in
  `records.json`) gives 306 to 640 B bodies with 518 to 1,097 differing bytes. The `build` field in `records.json` names the build of each body. The control without these patches gives 984 to
  1,226 B bodies.

## Inferences and limits

* The vote values are (), `H256`, `WithdrawalVote { destination: H160, usd: u64 }` and
  `DepositVote { user: H160, usd: u64 }` (field names from the target; the Rust type names are ours,
  and "deposit" is a guess from the field names that this packet does not test). The 0x3685970 policy is
  `HardQuorumPolicy { q: f64, i: f64 }` (field names and f64 writes from the target, name ours). Its
  serializer 0x420ccf0 matches only when rmp-serde `serialize_f64` is kept out of line (as the target calls
  it, 0x4199450, 486 B); the patched builds do that, and the unpatched build gives 728 B (720 differing bytes). The 136-byte row key is the size-only stand-in `([u8; 32], [u8; 32])`. `K`, `A`, `B` and `S` are stand-ins chosen only for their size:
  tracker rows of 104 and 48 B, `ValueState` rows of 104 B (`Sig`, two 32-byte words and
  a byte) and 32 B. The body bytes depend only on these sizes and on the callees. The real types are
  not identified. Every assignment of probe type to address follows the call chains above.
* The identity `.map(|e| e)` is the smallest source shape found that reproduces the shared
  store block the target uses for both `L1Iter` arms. The real source may use another adapter or
  wrapper with the same effect. Without it (control `control_no_adapter`) every body that iterates an L1Map differs (603
  to 656 B, 362 to 383 differing bytes).
* Field assignment to the Bridge2 fields (`withdrawal_signatures`, ...) follows batch 11. It
  does not come from this packet.
* Callee destinations are checked as FDE starts and for consistent binding. The bodies of the
  callees are not compared here. The `collect_seq` and `serialize_newtype_variant` instances
  are rmp-serde generics and are not claimed. The buffered `collect_seq` callees (0x4185510,
  0x4165370, 0x417e6e0, 0x4182200) are rmp-serde generics as well and remain open.
* Inlining differs between the two writer types in the target, and the probe gets that split only
  from two builds (patched and unpatched). One build that reproduces both is not found.

## Reproduce

```bash
python3 -B research/work-items/RE-001-i3917-bridge-vote-tracker-serializers/verify.py
python3 -B -m unittest tests.test_bridge_i3917_vote_tracker_serializers_115 -v
```

`verify.py --write` rewrites `records.json` and the `*.o.bin` bodies, and `register.py` refreshes
the twenty windows in `research/byte-windows/fp-bridge.json` and their evidence pins.
[offline.log](offline.log) holds the commands and outputs behind every number above.
