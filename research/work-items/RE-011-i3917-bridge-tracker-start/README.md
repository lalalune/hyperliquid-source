# RE-011 #3917: the node #115 signature tracker `start` function, two instances

Target: Linux x86-64 node #115 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Neither ELF is executed.

## Result

`probe/`, built by `cargo +1.95.0 build --offline --locked --release` (opt-level 3, ThinLTO, overflow checks, default
codegen units, no registry dependencies), contains functions equal to two complete FDEs (1,007 B) in every
non-relocation byte: 919 of 919. Two builds are identical. `verify.py` checks all 22 relocation fields against exact
target addresses, and checks that each probe field reaches the matching symbol, import, literal or `Location`.

| Function | Bytes | Tracker | Direct callers |
|---|---:|---|---|
| `0x3688f90` | 445 | `u64` key, empty digest, 72-byte value | `0x2399040`, `0x5344800`, `0x53445f0`, three large functions |
| `0x3689150` | 562 | (20-byte, `u64`) key, (20-byte, `u64`) digest, 72-byte value | `0x44d83f0` |

These are the same two tracker types as `0x368e2e0` and `0x368acd0` in `RE-011-i3917-bridge-signature-trackers`
(map at `+0x18`, same entry functions `0x3cd0950` and `0x3ccc690`). They are registered with that packet's
component, `l1-shared`. Neither function holds a `Location` of `l1/src/raw_signature_tracker.rs`, so the file is an
inference.

## Observations

- `start(key, digest)` looks up the key. If it is present the result is error 0x9e. Otherwise it inserts an open
  record whose vote map holds one entry: the digest with empty votes. The result is then 0x1a2, the `Ok` niche of the
  418-variant error type.
- The vote map is first built as a `BTreeMap` (`0x3707f60`, `0x37079a0`) and converted with `0x3bcbb10` or `0x3bcc840`.
- The record is placed with `L1Map` vacant-entry insertion (`0x370cc40`, `0x370b180`, `0x454b460`, `0x454e530`)
  followed by the "Out of bounds access" check of `base/src/l1_map/entry.rs:64:17`.

## Inferences (needed for byte equality; names are ours)

- The tree is built inside the conversion argument: `L1Map::from_iter({ let mut votes = BTreeMap::new(); ...; votes })`.
  Binding it to a local first moves one 24-byte copy (25 differing lines in `0x3688f90`).
- The `L1Map` vacant-entry `insert`, `insert_entry` and occupied `into_mut` have no `inline(always)` hint, unlike the
  copy in the earlier tracker packets. With the hint the bodies grow to 474 and 589 bytes.

## Limits

- Only these two bodies are claimed. The conversions `0x3bcbb10` (360 B) and `0x3bcc840` (380 B) are not:
  the closest probe bodies differ in one instruction (the target calls the stable sort through a GOT slot, the probe
  directly) or more. The entry functions `0x3cd0950` and `0x3ccc690` are larger in the target (1,094 and 1,229 B
  against 904 and 1,017 B). All of these are compared only as call destinations.
- The probe `Location` names its own file; the target line and column are pinned.

## Reproduce

```
python3 research/work-items/RE-011-i3917-bridge-tracker-start/verify.py
```

`--write` regenerates `records.json` and `body.bin`; without it the run fails on drift.
