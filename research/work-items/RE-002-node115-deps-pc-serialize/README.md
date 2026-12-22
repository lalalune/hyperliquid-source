# Pc rmp serializers of the abci S323 er element (partial)

Node #115 0x2bbb0b0 (403 B) and 0x2bbb250 (680 B) are complete .eh_frame FDEs. Both are a serde-derived
`Serialize` for a three-field struct, serialized with rmp-serde 1.3.0. The abci type S323
(RE-009-i3923-abci-rmp-serde-wave9) reaches them through the sequence writer 0x223a070, which walks
(u64 key at +40, element) pairs of stride 48.

## Observations (census.json, offline.log)
- The field keys are `p`, `P` and `c`. In 0x2bbb0b0 they are passed by `lea rsi; mov edx, 1` to the msgpack
  string writer, and 0x2bbb250 writes them inline as `0xa1, key` into a Vec. census.py reads them back from the
  capture and requires exactly [p, P, c].
- The element layout these bodies read: the `c` tag at 0 and its value at 8, `p` at 16, `P` at 24. Each field is
  left out when it is empty (p and P when 0, c when None), and the map length is the number of present fields.
- The probe (`src/lib.rs`, rustc 1.95.0, ThinLTO, 16 codegen units, prefixed jemalloc) gives bodies of the
  same length for both: 403 B (to_vec_named over a borrowed writer) and 680 B (`Serializer<Vec<u8>>` with
  struct map). Outside relocation fields **8 bytes differ in each** (351/403 and 628/680 raw-equal bytes):
  - the three per-field `is_named` checks are `cmp byte [r14+0xb or 0x1b], 0; je` in #115 and `cmp …, 1; jne` in
    the probe. The check in serialize_struct before them is already `cmp 0; je` in both.
  - the test of the `c` tag is `test bpl, bpl` in #115 and `test rbp, rbp` in the probe. The target loads the tag
    as a qword and tests only its low byte, so its tag may be narrower than the i64 tag of `Option<u64>`.
- Two independent builds give identical bodies.bin and census.json (offline.log).

## Inference
The control flow, frame, field order, skip rules and callees are the same. What remains is how LLVM sees the
`is_named` bool load and the width of the `c` discriminant. The real type of `c` (or its skip predicate) is
probably not plain `Option<u64>`.

## Unknown
- The real names of the struct and its fields' Rust types. `Pc` is a stand-in name.
- Tried without effect (8 bytes kept differing): NonZero p/P, an extra skipped field, a hand-written Serialize impl
  (406 B), 1/4/32 codegen units, rmp 0.8.14 with rmp-serde 1.3.1, serde 1.0.229, instantiating in the lib or the bin.
  Those attempts are not in offline.log; only the committed recipe is.
- Copies with the same shapes, not registered here: 0x3694d30, 0x537ebf0 (403 B) and 0x3695200, 0x537e940 (680 B).
  0x2bbad80 (811 B) is probably the serde_json form (not checked).

## Windows
`census.py` verifies both records against the capture. `windows()` produces the two shard rows in
research/byte-windows/deps-pc-serialize.json (component abci, labelled partial). They are not relocation-qualified.

## Reproduce
    research/work-items/RE-002-node115-deps-pc-serialize/build.sh work/pc
    python3 research/work-items/RE-002-node115-deps-pc-serialize/census.py --write work/pc
    python3 research/work-items/RE-002-node115-deps-pc-serialize/census.py
