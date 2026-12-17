# RE-012: serde default visitor methods of the 41 `NodeInfoRequest` struct-variant visitors (node #115)

- Component: `info-api` (owner proven per window by a data edge, see Attribution)
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (read as data, never executed)
- Issue: #3929 (lower-half unwind-start denominator). No gate change.
- Claim status: observation (relocation-qualified byte comparison) plus a layout inference (the harness enum has the same `Result` niche as the target enum; field types are placeholders)

## Result

123 complete `.eh_frame` `.text` FDEs, 14,104 B, all below the `.text` midpoint `0x3c04e80`, are newly registered
(prefix `node115-i3929-nirvd-`). None of them overlapped a registered window before this packet. All 123 are
relocation-qualified; 0 are raw-equal as whole windows (11,490 of 14,104 B are raw-equal; every other byte sits in a
recorded PC32/PLT32/GOTPCREL field).

| Method (`serde_core::de::Visitor`, `ContentDeserializer<serde_json::Error>` default body) | FDE size | Windows |
| --- | ---: | ---: |
| `visit_some` (`Unexpected::Option`, tag 8) | 102 B | 41 |
| `visit_newtype_struct` (`Unexpected::NewtypeStruct`, tag 9) | 102 B | 41 |
| `visit_byte_buf` (`Unexpected::Bytes`, tag 6, then frees the Vec) | 140 B | 41 |

Each of the 41 struct variants contributes exactly one window per method.

## Observations

- Every target body writes the Err discriminant `0x8000000000000036` into the returned
  `Result<Value, serde_json::Error>` and calls `invalid_type` through the GOT; `visit_some` and
  `visit_newtype_struct` then drop the `Content` argument (`0x2780900`).
- Each body loads one `Expected` vtable (PC32). Its slot 3, after `.rela.dyn` `R_X86_64_RELATIVE` resolution, is a
  `f.write_str(literal)` stub. The literal is `struct variant NodeInfoRequest::<Variant>` for all 123 bodies,
  over 41 distinct variants (listed per record in `census.json`).
- The 140 B family is not the same body as the already registered `serde_core::de::Visitor::visit_byte_buf`
  canonical `node115-rmp-json-w13-2713ae0`: the niche immediate differs (byte 67), so the foundation FDE twin search
  correctly left these unregistered.

## Inference

`NodeInfoRequest` is a 55-variant enum (55 branches, `RE-005-info-request-value-115`) deserialized through serde
`Content` buffering, which matches an internally tagged `#[serde(tag = ...)]` derive. A 55-variant enum whose
largest variant starts with a `String` leaves 54 capacity-niche values for the other variants, so `Result::Err`
takes `0x8000000000000036`. The harness enum (`harness/lib/src/lib.rs`) has exactly that layout:
41 struct variants with the observed names, one of them (`FileSnapshot`) holding Strings, and 14 unit variants named
`UnitPlaceholder0..13` because their names are not needed here. The default method bodies depend only on that
`Result` layout, so the placeholder field types do not change them.

## Unknowns

- Real field types of the 41 struct variants and names of the other 14 variants (not needed for these bodies).
- The per-variant visitor bodies that use the field types (about 41 unregistered FDEs of 2.4 to 5.7 KB from
  `0x1fb2590`) are not reproduced here.
- Relocation destinations are masked, not proven: the GOT `invalid_type`, `drop_in_place<Content>` and
  `_Unwind_Resume` targets are only required to be relocation fields.

## Attribution

`census.py` admits a candidate only if (1) it is one complete FDE that overlaps no registered window and no peer
packet row, (2) `tools/byte_progress.compare` against the harness body with its object relocations is
relocation-qualified with no relaxation, and (3) exactly one PC32 field resolves to an `Expected` vtable whose
`expecting()` literal starts with `struct variant NodeInfoRequest::`. Harness templates are the
`serde_core::de::Visitor::{visit_some,visit_newtype_struct,visit_byte_buf}` object functions that contain the
`0x8000000000000036` immediate (the harness defines no other type with that niche). Generation saw 123
relocation-qualified candidates and rejected none at the ownership gate.

## Reproduce

```sh
cd research/work-items/RE-012-i3929-node-info-request-visitor-defaults/harness
RUSTFLAGS="-C save-temps" CARGO_TARGET_DIR=/tmp/nirt cargo +1.95.0 build --release --locked
cd ../../../..
python3 research/work-items/RE-012-i3929-node-info-request-visitor-defaults/census.py --generate /tmp/nirt/release/deps
python3 research/work-items/RE-012-i3929-node-info-request-visitor-defaults/census.py
python3 tools/register_census_delta.py research/work-items/RE-012-i3929-node-info-request-visitor-defaults
python3 -m unittest tests.test_node_info_request_visitor_defaults_115 -v
(cd research/work-items/RE-012-i3929-node-info-request-visitor-defaults && sha256sum -c MANIFEST.sha256)
```

`offline.log` holds the build, generate, verify and test output behind every number above.
