# RE-002 i3929: rmp-serde sequence serializers reached through indexmap serde_seq

Issue #3929, node #115 (SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).
Toolchain rustc 1.95.0, node release profile (lto = "thin", opt-level 3, overflow-checks, default codegen units).

## Observations

- `verify.py --build` compiles `harness/` and compares every function owned by a published crate
  (rmp-serde, serde_core) with each #115 function that has no window yet. Agreement means the whole FDE
  extent is equal outside relocations, at least 128 fixed bytes, and every relocation points at a target
  consistent with the compiled symbol.
- Five #115 functions agree (`records.json`, `bodies.bin`): three distinct bodies, two of them found twice.
  See `offline.log` for the build output, replay totals and rejected controls
  (flipped byte, shifted start, dropped relocation).
- A second build and a build of the packet copied below another root reproduce 5 of 5 records.
  The same harness built with one codegen unit reproduces 0 of 5.
- `--register` adds 5 windows (5,747 bytes) to `research/byte-windows/dep-vendored-crates-06.json`;
  none were registered by other packets, and `overlaps.py` prints nothing.

| start | bytes | compiled function |
|---|---|---|
| 0x2204470 | 998 | `<&mut rmp_serde::Serializer<&mut FallibleWriter>>::collect_seq::<&IndexMap<_, _>>`, 8-byte key and value stand-ins |
| 0x416a950 | 998 | same body |
| 0x2238e30 | 1293 | same serializer and map shape, other crate partition (not the 998-byte body) |
| 0x4148e50 | 1293 | same body |
| 0x52d1f70 | 1165 | owned-writer form `<&mut rmp_serde::Serializer<Vec<u8>>>::collect_seq::<&IndexMap<_, _>>`, built by crate `q0n` (IxSeq fields in a struct and nested in Vec, plus three `#[serde(flatten)]` users) |

## Inference

The target functions take a pointer to the map and read the entries vector (pointer at +8, length at +0x10),
then pass `(&key, &value)` from buckets of 24 bytes. That is `Serializer::collect_seq(&IndexMap)`, which is what
`indexmap::map::serde_seq::serialize` does, so the stand-in `base::IxSeq` serializes through that helper.
The key and value types in #115 are not known; `K8` (a `u64` newtype) is a layout stand-in only.

## Limits and negative results

- 36 of the 50 direct calls reach a callee of the same size in the build; callee identity is checked by
  relocation target consistency, not by callee bytes.
- Only code of published crates is credited, under `dependency` vendored-crates (`rmp-serde`).
- One owned-writer form (0x52d1f70) is reproduced. The other owned-writer shape (777 bytes, 0x2215d60 and copies) is not
  reproduced by this harness; the closest compiled body differs in register allocation around the
  config bytes.

## Reproduce

    python3 research/work-items/RE-002-i3929-indexmap-serde-seq/verify.py            # replay, no compiler
    python3 research/work-items/RE-002-i3929-indexmap-serde-seq/verify.py --build DIR # rebuild and compare
    python3 tests/test_i3929_indexmap_serde_seq_115.py
