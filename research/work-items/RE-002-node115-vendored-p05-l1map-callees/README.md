# Callees of the foundation L1Map serde visitors in node #115 (vendored-crates part 5, issue #11389)

`RE-001-node115-foundation-l1-map-serde-visitors` rebuilds the `L1Map` `Deserialize` visitors from Rust source and
registers the visitors. Its census also counts called functions whose compiled body is equal to the function the target
calls (`callee_bodies`), but it does not register them. This packet builds that harness unchanged (`build.sh`) and
registers the called functions from serde_json 1.0.154, rmp-serde 1.3.0 and alloc 1.95.0 that are complete node #115
functions with no window yet.

| Result | Value |
|---|---|
| Complete functions equal outside relocation fields | 14 (10,909 bytes) |
| Bytes also equal without masking | 9,956 |
| Distinct compiled bodies | 8 |
| Builds compared | 2 separate builds, identical selection (`offline.log`) |

Every record is a complete `.eh_frame` function of #115 that no other window covers. The compiled body has the same
length and the same bytes outside its relocation fields. The relocation fields are zero in the objects. They are not filled
from the target: `check_location_proof` (from `RE-002-i3929-serde-content-visitor-census`) checks that each target
operand names an object of the right kind. `census.py` verifies the stored records against the capture; the test flips a
byte and changes an extent and checks that both are rejected.

| Crate | Functions | What |
|---|---|---|
| serde_json | 7 | `MapAccess::next_key_seed::<Ipv4Addr>` (2 copies), `SeqAccess::next_element_seed` for the row tuples of four maps |
| rmp-serde | 2 | `Deserializer::any_inner` for the `Rows` visitor of a map keyed by the uninhabited `NoVoter` (2 copies) |
| alloc | 5 | `DedupSortedIter::next` (2 copies) and its drop glue (3 copies), used by `BTreeMap::from_iter` |

## What is and is not shown

- Owner: the crate of the impl in the v0 symbol (for `core::ptr::drop_in_place` the crate of the dropped type). This
  agrees with `RE-001-node115-function-owners` for all 14 (crate:serde_json, crate:rmp_serde, sysroot:alloc). The
  windows carry the dependency tags `vendored-crates` and `rust-alloc`; they are not first-party credit.
- The type names in the symbols are the names used by the harness. The README of the foundation packet says which are
  stand-ins (`NoVoter` maps never decode a value; several key/value pairs compile to the same code). A function here is
  equal because the layouts and readers are equal; the label does not identify the type in the node. The 87-byte drop
  glue in particular depends only on the layout of the iterator.
- Not included: `MapAccess::next_value_seed::<LegMap<UserTokenLegState>>` (target 0x1dbb890, 222 bytes) comes out
  220 bytes here: the target tests the `Result` tag with `cmp dword [rsp+8],1`, this build with `cmp byte [rsp+8],0`.

## Reproduce

```sh
bash build.sh OUT1 && bash build.sh OUT2
python3 census.py --write OUT1 OUT2
python3 census.py
```

2026-12-23 owner fix (RE-002-node115-core-owner-corrections-4): the core::ptr::drop_in_place glue window(s) 0x1c57de0, 0x34a74b0, 0x4c2d500 are now tagged dependency rust-core instead of rust-alloc (registry rule: drop glue is rust-core). The other windows of this packet keep their tags. No extent, body, relocation, label or count changed.
