# RE-002: node 115 result drops that call an out-of-line field drop (#3929)

Target: Linux x86-64 hl-node 115, sha256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static only: the captured binary is read, never executed. Every number below is in [offline.log](offline.log)
or in the `summary` and `records` of [windows.json](windows.json).

## Question

Small `drop_in_place` functions near the L1Map results of the first RE-002 packets drop an `rmp_serde` error or
call one other drop. Which wrapper layouts are they, and does rustc 1.95.0 produce the same code?

## Observations

- 9 complete FDEs (734 bytes) equal a compiled `drop_in_place` body in every byte outside the four-byte relocation
  fields. 608 bytes are raw-equal before any placement. The windows use 3 distinct compiled bodies.
- The three layouts are `Result<repr(C) ([u64; 1], T, [u64; 1]), rmp_serde Error>` (3 windows),
  `Result<repr(C) ([u64; 3], T, [u64; 1]), rmp_serde Error>` (2) and `Result<repr(C) ([u64; 4], T), rmp_serde Error>` (4).
  For each window, every compiled body that agrees has the same leading and trailing words.
- `T` is only reached through one call to its drop. The code fixes where `T` sits, not what it is, so the labels
  name it `T`. In the harness `T` is an L1Map of droppable rows.
- References, checked per field by `match.py`: 9 jump tables select the same offsets as in the compiled table,
  9 calls go to the registered `drop_in_place::<std::io::Error>`, and 9 go to the registered allocator function.
  The 9 calls to the drop of `T` are not compared: 8 have a window whose label names other types and 1 has no window.

## Method

`harness/gen.py` writes `main.rs` from `harness/specs/opaque_field.py`, built as its own crate. The rows are
`Droppable<[u64; n]>` (`O<n, 2>` in the harness), a destructor that calls an opaque function a few times. That
weight keeps the drop of the map out of line in every wrapper, as in #115. `match.py --match` compares each
uncompared FDE of 40 bytes or more with every compiled body of its length and refuses a body when an import, the
allocator, a jump table or the `io::Error` drop disagrees. None was refused. Extents already registered are skipped.
When a body only calls the drop of a harness type, `match.py` replaces that type with `T` in the label.

## Inference and limits

- Wrapper offsets and the error type are established. `T`, the payload words, names and owners are not.
- Relocation fields are masked and no linked image is claimed.
- The windows are compiler-generated and tagged `rust-core`. `foundation` is the research allocation, not first-party
  credit. No gate changes.

## Reproduce

```sh
DROPGLUE_OUT=$(mktemp -d)/out python3 research/work-items/RE-002-node115-opaque-field-result-drop-glue/match.py --build --match --check
python3 tools/run_tests.py --only test_opaque_field_result_drop_glue_115.py
```
