# RE-001-i3924-kind-lists-l1map-extend

- **Target:** Linux x86-64 node #115 (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
- **Component / issue:** `action-dispatch` (#3924).
- **Build:** rustc 1.95.0, `harness/` (crate `kind_lists_extend` + stand-in crate `up`), release profile opt-level 3,
  overflow-checks, thin LTO, 16 codegen units; `verify.py --rebuild` compiles it with `cargo +1.95.0 rustc --offline --locked`.

## Result

Two complete #115 FDEs are reproduced by one compiled body (`bodies.bin`):

| node FDE | bytes | raw equal | relocation fields | destination |
|---|---|---|---|---|
| `0x2cf9c20` | 602 | 596 | 2 (call rel32) | `0x2dbdb20` |
| `0x4d52900` | 602 | 596 | 2 (call rel32) | `0x4dd9bd0` |

Every byte outside the two call fields is equal (see `offline.log`). The two node copies differ only in those
fields; their destinations are the two 1,118-byte `L1Map<Key16, NonZeroU64>::insert_direct` copies already
registered by `RE-001-node115-foundation-l1map-insert-wave4` (`node115-i3906-l1map-w4-2dbdb20`, `-4dd9bd0`).
In this harness the callee is an out-of-line stub, so `records.json` marks the callee bodies as different
(`31 bytes built, 1118 in the node`): this packet proves the extend body, not the callee. The call
destinations were read from the node displacements only to name them; no target byte is written into the body.

## What the function is (observation, then inference)

- Observed: 0x2cf9c20 is called once, from 0x2bf2653 inside the 3,012-byte FDE 0x2bf1e90; 0x4d52900 is called
  from 0x54ce180 and 0x54ced90 (FDEs 0x54cd990 / 0x54ce5a0, 3,084 B). Those callers are not registered yet.
  The 0x2bf1e90 caller also calls the registered action-dispatch two-map argument wrapper 0x2c506f0 and drops a
  `(Vec, Vec, Vec)` (0x2ca6ae0). It builds the 0x68-byte iterator in place: list pointers rsp+0x1e0..0x228
  (three 0x18-byte Vecs), alive range 0..3, kind bytes 0,1,2, and both FlatMap front/back slots `None` (byte 3).
- Observed: the callee receives `rdi = &mut map`, `rsi = &key` (u8 tag 1, u8 kind, u64 at +8), `rdx = value`.
  The same caller inserts tag-0 keys (`0x0000`, `0x0100`) into the same map directly.
- Inferred source shape (stand-in names, `harness/`):
  `map.extend([Kind::A, Kind::B, Kind::C].into_iter().zip(lists.iter()).flat_map(|(k, v)| v.iter().map(move |&(a, b)| (Key::B(k, a), b))))`
  with `impl Extend<(K, V)> for L1Map<K, V>` whose body is a plain `for (k, v) in iter` loop calling `self.insert(k, v)`.
- Unknown: the real names of `Kind`, `Key`, `Lists` and what the three lists hold; only layouts are established.
- Owner: action-dispatch (the iterator and closures come from the action handler callers above; the map type
  is the foundation L1Map). Not a dependency function.

## Negative controls (`control.py`, outputs in `offline.log`)

- zip order `lists.iter().zip([Kind; 3])`: 598 bytes;
- `extend` written as `iter.into_iter().for_each(..)`: 235 + 34 bytes (fold split out);
- insert stub that does not keep the value live: 586 bytes (value argument removed).

`verify.py --controls` also rejects 8 corrupted replays; 10 control kinds do not apply.

## Reproduce

    python3 -B research/work-items/RE-001-i3924-kind-lists-l1map-extend/verify.py
    HLM_TARGET=<scratch> python3 -B research/work-items/RE-001-i3924-kind-lists-l1map-extend/verify.py --rebuild --controls
    python3 research/work-items/RE-001-i3924-kind-lists-l1map-extend/control.py <scratch>
