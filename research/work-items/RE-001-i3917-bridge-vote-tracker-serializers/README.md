# RE-001 · #3917 · Bridge2 vote-tracker MessagePack serializers (relocation-qualified)

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The four 585/600-byte serializers reached from the Bridge2 state serializer 0x44d2370 through its
tracker-field helpers (0x44fb690, 0x44f7b50, 0x44f78f0, 0x44f85b0; see
[batch 11](../RE-011-node115-bridge-identity-batch-11/)) are rebuilt from Rust source. All four
are **relocation-qualified**, not raw-equal: every byte outside the 11 RELA fields per body is equal,
and every field destination is checked. 2,370 B, 4 newly registered `bridge` windows.

| Window | Extent | Bytes | Row stride | Own `collect_seq` callee |
| --- | --- | ---: | ---: | --- |
| `node115-i3917-bridge-vote-tracker-ser-3683980` | 0x3683980..0x3683bc9 | 585 | 0x68 | 0x4186fd0 |
| `node115-i3917-bridge-vote-tracker-ser-3683bd0` | 0x3683bd0..0x3683e19 | 585 | 0x68 | 0x41625c0 |
| `node115-i3917-bridge-vote-tracker-ser-36842c0` | 0x36842c0..0x3684518 | 600 | 0x30 | 0x4160910 |
| `node115-i3917-bridge-vote-tracker-ser-3685e30` | 0x3685e30..0x3686088 | 600 | 0x30 | 0x41964c0 |

## Observations (target)

* Each body writes a 3-entry map or array (runtime `is_named` byte at serializer +0xb), then the
  keys `name` (0x45a108), `hsc` (0x79d329) and `i` (0x79ccae). `name` is a `String` at +0x0,
  `hsc` is written as an empty array (`write_array_len` with 0: a unit struct in rmp-serde), and `i`
  is an `L1Map` at +0x18 whose `VecDeque` capacity carries the `BTreeMap` niche.
* The rmp writers are called out of line: `write_map_len` 0x3d4f6d0, `write_array_len`
  0x3d50270, `write_str` 0x41c6110. The same three destinations appear in all four bodies.
* Each body calls its own `collect_seq` instance; the four destinations are distinct.
* The two 585 B bodies are equal outside their `collect_seq` call field, as are the two 600 B
  bodies. The 585 and 600 B pairs differ by row stride (0x68 vs 0x30) and register allocation.
* Two other CGU copies of each shape are already registered under `abci` by
  [RE-009 wave 3](../RE-009-i3923-abci-struct-and-prim-serializers-wave3/) (0x28a6990,
  0x28a7a80, 0x28a81d0, 0x28a8ea0, 0x5370490, 0x5370950, 0x5371b90, 0x53735b0). They are
  called by the tracker-field helpers of the Bridge2 parents 0x291e600 and 0x5afb950, so they
  are probably bridge code too. This packet does not change them and does not reuse their source.

## Source model ([probe/](probe/))

* `#[derive(Serialize)] VoteTrackerInner<P, K, V> { name: String, hsc: P, i: L1Map<K, UniqueKeyState<V>> }`
  with `P` a unit struct, on `rmp-serde` 1.3.0 (`Serializer<&mut Vec<u8>>`).
* `L1Map` lives in a separate `base` crate (the target paths say `base/src/l1_map`), with
  `Serialize` written as `s.collect_seq(self.iter().map(|e| e))` over an enum iterator.
* Built as an rlib linked into a bin with thin LTO, `codegen-units = 16`, Rust 1.95.0.
* `verify.py` copies `src/node-runtime/vendor/rmp-0.8.15` and marks `write_str`,
  `write_array_len` and `write_map_len` `#[inline(never)]`. This is a codegen-context control. In
  the node these writers are 1,270, 713 and 713 B: `do_reserve_and_handle` is inlined into them,
  so they are too large to inline into callers. In a small probe they stay small and get inlined.
  The control without the patch gives 984/996 B bodies.

## Inferences and limits

* `K` and `V` are stand-ins chosen only for the row size: 104 B rows for the 0x3683980 pair
  and 48 B rows for the 0x36842c0 pair. The body bytes depend only on the stride and the callees.
  The real key and value types are not identified. Which stand-in maps to which address within a
  pair is arbitrary. The bodies of a pair are equal outside the call field.
* The identity `.map(|e| e)` is the smallest source shape found that reproduces the shared
  store block the target uses for both `L1Iter` arms. The real source may use another adapter or
  wrapper with the same effect. Without it (control `control_no_adapter`) the bodies are 603/615 B
  with 362 to 363 differing bytes.
* Field assignment to the Bridge2 fields (`withdrawal_signatures`, ...) follows batch 11. It
  does not come from this packet.
* Callee destinations are checked as FDE starts and for consistent binding. The bodies of the
  callees are not compared here. The four `collect_seq` instances are rmp-serde generics and
  are not claimed.

## Reproduce

```bash
python3 -B research/work-items/RE-001-i3917-bridge-vote-tracker-serializers/verify.py
python3 -B -m unittest tests.test_bridge_i3917_vote_tracker_serializers_115 -v
```

`verify.py --write` rewrites `records.json` and the `*.o.bin` bodies, and `register.py` refreshes
the four windows in `research/byte-windows/fp-bridge.json` and their evidence pins.
[offline.log](offline.log) holds the commands and outputs behind every number above.
