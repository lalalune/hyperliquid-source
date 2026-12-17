# RE-001 · #3917 · Bridge2 vote-tracker MessagePack serializers (relocation-qualified)

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Six first-party serializers under the Bridge2 state serializer 0x44d2370 are rebuilt from Rust
source. The tracker-field helpers 0x44fb690, 0x44f7b50, 0x44f78f0 and 0x44f85b0 (see
[batch 11](../RE-011-node115-bridge-identity-batch-11/)) call four `VoteTrackerInner` serializers.
The two validator-set trackers reach two `UniqueKeyState` serializers through their
`collect_seq`. All six are **relocation-qualified**, not raw-equal: every byte outside the RELA
fields is equal and every field destination is checked. 3,630 B, 6 `bridge` windows.

| Window | Extent | Bytes | RELA | Own `collect_seq` callee |
| --- | --- | ---: | ---: | --- |
| `node115-i3917-bridge-vote-tracker-ser-3683980` | 0x3683980..0x3683bc9 | 585 | 11 | 0x4186fd0 |
| `node115-i3917-bridge-vote-tracker-ser-3683bd0` | 0x3683bd0..0x3683e19 | 585 | 11 | 0x41625c0 |
| `node115-i3917-bridge-vote-tracker-ser-36842c0` | 0x36842c0..0x3684518 | 600 | 11 | 0x4160910 |
| `node115-i3917-bridge-vote-tracker-ser-3685e30` | 0x3685e30..0x3686088 | 600 | 11 | 0x41964c0 |
| `node115-i3917-bridge-vote-key-state-ser-36811f0` | 0x36811f0..0x3681466 | 630 | 12 | 0x4170970 |
| `node115-i3917-bridge-vote-key-state-ser-367ee80` | 0x367ee80..0x367f0f6 | 630 | 12 | 0x416d870 |

The first four landed in 5e92fc36bb; the two `UniqueKeyState` windows are added by the follow-up.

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
* The writers are called out of line: `write_map_len` 0x3d4f6d0, `write_array_len` 0x3d50270,
  `write_str` 0x41c6110, and 0x41ab1d0. Each binds to the same destination in every body.
* Each body calls its own `collect_seq` instance; the six destinations are distinct.
* Call chain: tracker 0x36842c0 calls 0x4160910, which calls 0x36811f0 (at 0x4160c92), which
  calls 0x4170970. Tracker 0x3685e30 calls 0x41964c0, which calls 0x367ee80 (at 0x4196842),
  which calls 0x416d870. The probe types bind the same way.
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
  `write_str`, `write_array_len`, `write_map_len` and `serialize_newtype_variant`
  `#[inline(never)]`. This is a codegen-context control. The target calls all four out of line
  (its writers are 1,270, 713 and 713 B, with `do_reserve_and_handle` inlined into them). In a
  small probe they stay small and get inlined. The control without these patches gives 984 to
  1,226 B bodies.

## Inferences and limits

* `K`, `A`, `B`, `S` and the withdrawal `V` are stand-ins chosen only for their size:
  tracker rows of 104 and 48 B, `ValueState` rows of 104 B (`Sig`, two 32-byte words and
  a byte) and 32 B. The body bytes depend only on these sizes and on the callees. The real types are
  not identified. Within the 0x3683980 pair the stand-in to address assignment is arbitrary;
  for the validator-set functions it follows the call chain above.
* The identity `.map(|e| e)` is the smallest source shape found that reproduces the shared
  store block the target uses for both `L1Iter` arms. The real source may use another adapter or
  wrapper with the same effect. Without it (control `control_no_adapter`) every body differs (603
  to 656 B, 362 to 383 differing bytes).
* Field assignment to the Bridge2 fields (`withdrawal_signatures`, ...) follows batch 11. It
  does not come from this packet.
* Callee destinations are checked as FDE starts and for consistent binding. The bodies of the
  callees are not compared here. The `collect_seq` and `serialize_newtype_variant` instances
  are rmp-serde generics and are not claimed. The withdrawal `UniqueKeyState` serializers
  (0x3680740, 710 B; 0x367e750, 664 B) and the key serializers 0x367d400, 0x367f3a0 (1,162 B),
  0x3681900 (1,014 B) and 0x367fc60 (1,062 B) remain open.

## Reproduce

```bash
python3 -B research/work-items/RE-001-i3917-bridge-vote-tracker-serializers/verify.py
python3 -B -m unittest tests.test_bridge_i3917_vote_tracker_serializers_115 -v
```

`verify.py --write` rewrites `records.json` and the `*.o.bin` bodies, and `register.py` refreshes
the six windows in `research/byte-windows/fp-bridge.json` and their evidence pins.
[offline.log](offline.log) holds the commands and outputs behind every number above.
