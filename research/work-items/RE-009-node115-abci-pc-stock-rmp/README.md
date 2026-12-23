# RE-009: Pc writers 0x2bbb0b0 / 0x2bbb250 rebuilt with stock rmp-serde

- Component: `abci` (issue #3923), with the exchange copies of the same bodies (#3919). No window, gate or count changes.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Read as data, never run.
- Question: [RE-002-node115-pc-field-writers](../RE-002-node115-pc-field-writers/README.md) matches the two Pc writers
  (and their four copies) outside relocation fields, but only after adding `#[inline]` to `serialize_u64` in a scratch
  copy of rmp-serde 1.3.0. Its README leaves open which source attribute, crate boundary or codegen-unit layout gave that
  decision in #115. Can the same bodies be produced without changing any dependency source?

## Result (offline.log)

Yes. With unmodified rmp-serde 1.3.0 (build.sh checks the digest of its `encode.rs`), rustc 1.95.0, ThinLTO,
16 codegen units and prefixed jemalloc, the probe gives both bodies **byte-identical** to the committed
RE-002-node115-pc-field-writers `bodies.bin` (same SHA-256), so both match the target outside relocation fields:

| Start | Bytes | Raw-equal | Non-relocation differences |
| --- | ---: | ---: | ---: |
| `0x2bbb0b0` | 403 | 359 | 0 |
| `0x2bbb250` | 680 | 636 | 0 |

Two clean builds give the same `result.json`. The source form that does it ([types/src/lib.rs](types/src/lib.rs)):

1. The element type is in its own crate (`types/`, crate `pc_types`); the writers (`src/lib.rs`) are in another crate,
   so both the `Serialize` instance for `Pc` and the rmp-serde serializer methods are generic code instantiated
   downstream.
2. `p` and `P` are `Option<NonZeroU64>` (absent = 0 in memory, so the layout read by the target is unchanged) and `c` is
   `Option<u64>`.
3. The three skip predicates are `map_or(true, |_| false)` helper functions. `Option::is_none` gives other branch code.

Negative controls ([control.sh](control.sh), in offline.log), each on a disposable copy:

| Control | Raw-equal (403 / 680) | Non-relocation differences per body |
| --- | --- | ---: |
| `Option::is_none` as the three skip predicates | 351 / 628 | 8 |
| `Pc` defined in the writer crate (no crate boundary) | 353 / 630 | 6 |

The 8-byte form is the original partial result of
[RE-002-node115-deps-pc-serialize](../RE-002-node115-deps-pc-serialize/README.md).

## Inference

In #115 the element type is most likely defined in a different crate from the code that serializes it. Its derive
instance and the rmp-serde methods it calls then share a codegen unit before ThinLTO, which the scratch `#[inline]`
attribute imitated. The `map_or` predicates and the `NonZeroU64` options are stand-ins that give the same machine code.
They are not proved to be the real source.

## Unknown

- The real type and field names (`Pc`, `p`, `P`, `c` are stand-ins), the real crate and the real predicate source.
- The four copies (`0x537ebf0`, `0x537e940`, `0x3694d30`, `0x3695200`) are not rebuilt here. They reuse the same
  bodies in RE-002-node115-pc-field-writers.

## Reproduce

    research/work-items/RE-009-node115-abci-pc-stock-rmp/build.sh work/pc-stock
    python3 research/work-items/RE-009-node115-abci-pc-stock-rmp/check.py --write work/pc-stock
    research/work-items/RE-009-node115-abci-pc-stock-rmp/control.sh work/pc-stock-control
    python3 research/work-items/RE-009-node115-abci-pc-stock-rmp/check.py

`check.py` without arguments needs no build: it checks `result.json` against the committed pc-field-writers bodies and
the capture.
