# RE-002 · JSON RandomState and Value cleanup

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Identify [four rust-core FDEs](windows.json) through serde_json
1.0.154. The [compiler sections](source-code.bin) match 486 bytes
before relocation. All 543 [linked bytes](linked-code.bin) match
without masking.

| Address | Role | Before | After |
| --- | --- | ---: | ---: |
| 0x5c55420 | RandomState FnOnce | 46 | 60 |
| 0x5c55460 | Vec of IndexMap buckets | 184 | 203 |
| 0x5c57660 | Vec of IndexMap buckets | 223 | 240 |
| 0x5c57900 | Single bucket | 33 | 40 |

## Independent placement

The [probe](probe/src/main.rs) uses the serde_json features and
release profile from the [Wave 5 exercise](../RE-002-node115-thinlto-wave5-census/w5_serde_http/Cargo.toml).
The [lock](probe/Cargo.lock) selects IndexMap 2.5.0. An initial
parse and pretty-print alone left the RandomState accesses inline.
Exercising nested maps, streams and conversions emits both named
storage methods in serde_json. The probe models only this dependency
slice. The original feature graph remains unknown.

* In the disjoint Option drop at 0x5c55530 the compiler intervals
  [0,157) and [272,545) agree after resolving their fields. The
  three Value calls agree on 0x5c57750. The calls at offsets 411
  and 445 locate the 203-byte Vec and the individual bucket.
* The 425-byte Value method has two matching compiler intervals
  [203,248) and [254,328), both shifted four bytes. Both call
  the 240-byte Vec. Preserve the full gap elsewhere.
* The first 303 bytes at 0x5c558a0 agree with serialize_map after
  resolving its fields. Both TLS instructions give −1104.
  Its offset 288 identifies one of thirteen identical-shaped
  storage helpers. That 83-byte helper at 0x5c575e0 matches in
  full. The serializer itself is 15 bytes longer than the source.
* The four measurements supply no placement operands. Verify
  the aligned unwind sequences around both Vec methods. Only
  the 60-byte FDE immediately before the smaller Vec is used
  for the preceding FnOnce. The [report](linked-comparison.json)
  retains all source aliases, disjoint intervals and 64 LSDA bytes.
  No witness is credited. Original hash suffixes remain inferred.

## Verification

[Replay](rebuild.py) applies nine GOTPCREL, eight PLT32 and two
GOTTPOFF fields. The unmodified serde_json object also links with
the rustc 1.95.0 bundled rust-lld at both the inferred displacement
and an offset eight bytes higher. All 19 individual perturbations,
six wrong TLS encodings, four one-byte shifts and 61 alternate
bindings fail. Alternative bindings differ by 165 bytes combined.

```sh
p=research/work-items/RE-002-node115-json-randomstate-drop-link
CARGO_BUILD_JOBS=1 python3 -B "$p/rebuild.py" --build-dir work/json-randomstate
python3 -B "$p/rebuild.py" --objects work/json-randomstate/release/deps
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Two offline builds reproduced all hashes. Separate checks verified
the byte intervals and disjointness, rejected all 543 single-byte
source mutations and eight malformed TLS inputs, and rejected
registry conflicts in ID, start and digest. No captured executable
was run.
