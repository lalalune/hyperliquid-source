# RE-002 (11389): pretty-JSON writers of ReferenceOracleConfigChange

Linux x86-64 node 115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only: no captured binary was run and nothing touched the network. New code is MIT.

## Result

Three complete .eh_frame .text FDEs, **0x2753090, 0x4209210, 0x4d74500, 415 B each, 1,245 B**, equal the
rustc 1.95.0 body of `<ReferenceOracleConfigChange as Serialize>::serialize::<&mut serde_json::Serializer<&mut Vec<u8>,
PrettyFormatter>>` in every byte outside their relocation fields, 1,065 of 1,065, and every relocation destination is
decoded in node 115 by verify.py: one harness callee maps to one node callee per window. The relocation fields stay
masked; none were filled from the target. Component `risk`, as for the registered visitors of this type; serde_derive
code generated in the first-party crate. Newly registered in shard `research/byte-windows/fp-p12-reforacle-change-json.json`.

## Observations, logged in offline.log

- Each window has one caller, the registered pretty `collect_seq` writers 0x2533cd0, 0x45f2f30 and 0x503d570 over
  the map from `ReferenceOracleKey` to `ReferenceOracleConfigChange`; call sites 0x2534088, 0x45f32fd, 0x503d928.
- The writer opens the JSON object, writes the one-byte keys m, n, r unconditionally and k, c only when their
  `Option<bool>` byte is not 2, None. Field layout read from the loads: n `Option<usize>` at +0, r
  `Option<f64>` at +0x10, k at +0x20, c at +0x21, m `Option<ReferenceOracleMode>` at +0x22.

## Source

`harness/` is a copy of `RE-002-node115-trading-state-encoders/harness` at the same directory depth, so its
relative path dependencies resolve unchanged, with one change in `l/src/trackers.rs`: that harness skips all five
fields through `is_default`; here m, n, r carry no attribute and k, c use
`skip_serializing_if = "Option::is_none"`. The panic `Location` data compares equal after
`--remap-path-prefix` of the vendored serde_json 1.0.154 directory onto the z_vendor path node 115 carries. The
build is the harness profile: opt-level 3, overflow checks, thin LTO, default codegen units; objects of
`trading_state_encoders_one`.

## Controls, verify.py --controls, logged in offline.log

Each source change in targets.json is built and must lose all three windows: k and c through `is_default`, which
gives a 394 B writer that reloads k and c late; the original harness definition with all five skipped; c not
skipped; opt-level 2.

## Unknowns

The real type and field names are not proven; another type with the same layout and attributes compiles the same.
Why `Option::is_none` and `is_default` differ in codegen is not analysed.

## Reproduce

```
p=research/work-items/RE-002-i11389-p12-reforacle-change-json
(cd $p && sha256sum -c MANIFEST.sha256)
python3 -B $p/verify.py
python3 -B $p/verify.py --build
python3 -B $p/verify.py --controls
```
