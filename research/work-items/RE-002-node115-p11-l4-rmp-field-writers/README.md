# RE-002 · p11: four rmp-serde field writers of the L4 order MessagePack record

Target: Linux x86-64 node 115, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result

**4 functions, 668 bytes, equal to node 115 outside the masked relocation fields (600 bytes raw-equal).** None was registered before.

| start | bytes | field of 0x25ddf30 | value | compiled from |
| --- | ---: | --- | --- | --- |
| 0x260e470 | 153 | `triggerPx`, `origSz` | price newtype over `f64`, text from an out-of-line formatter called through the GOT | [harness](harness), rmp user crate at 2 codegen units |
| 0x260eef0 | 138 | `tif` | `Option<Tif>` (None is tag 5 -> nil, else tail call to `Tif::serialize` 0x25da5c0) | probe of [direct-tif](../RE-001-node115-function-owners/direct-tif/README.md) |
| 0x260ee30 | 185 | `cloid` | `Option<Cloid>`, 16 bytes through impl-serde 0.4.0 `serialize_raw` into a 34-byte buffer | probe of [direct-cloid](../RE-001-node115-function-owners/direct-cloid/README.md) |
| 0x260fa80 | 192 | `children` | `Vec` of the order record (`collect_seq`) | probe of [direct-children](../RE-001-node115-function-owners/direct-children/README.md) |

All four are `<rmp_serde::encode::Compound<W, C> as SerializeStruct>::serialize_field` instances for
`rmp_serde::Serializer<Vec<u8>>` with the key passed at run time (the struct-as-map flag at byte +0x1b of the serializer chooses whether the
key is written). They are called only from the L4 order writer 0x25ddf30 (call sites listed in the RE-001 probe READMEs and in
RE-012-info-l4-flags-115). Attribution: published-crate generic instances, so `foundation` with dependency `vendored-crates`.

## Method

* 0x260e470: [harness](harness) is the L4 order projection of RE-006-i3921-l4-snapshot-serialize with the order record of
  RE-012-info-l4-timestamp-115 (MIT), changed here in three places: `Price::serialize` writes the text of a separate crate
  (`pxfmt`, a stand-in: node 115 calls the first-party formatter 0x44a61d0 through GOT slot 0x64e5bd8, so only the call form is
  reproduced, not the callee), `cloid` is `Option<primitive_types::H128>` and `tif` is `Option<Tif>` with a hand-written
  five-variant `Tif::serialize`. The writer also comes out equal at 1 codegen unit; it differs at 3 to 8 (write_str result checked).
* 0x260eef0, 0x260ee30, 0x260fa80: the probes committed by the RE-001 owner work (issue 11362) already compiled these bodies and proposed
  the registrations without writing them. Their `dynamic` and `children` functions are `#[inline(never)]` wrappers whose whole body is
  the inlined rmp-serde `serialize_field`. Their build uses `--emit=obj`, 1 or 2 codegen units and, for cloid and children,
  `-Cpasses=argpromotion`. This packet runs those build scripts unchanged and does the comparison and registration.
* [compare.py](compare.py) selects, per target, the compiled function of equal length that equals the target outside its relocation
  fields, requires one distinct body, checks that direct calls land on unwind-table starts, and flips every unmasked byte
  (604 negative controls, all fail as expected, plus a one-byte shift per window).

## Observed, inferred, unknown

* Observed: equal length and equal bytes outside the masked relocation fields for all four; a second clean build in another directory
  gives the same bodies ([offline.log](offline.log)).
* Inferred: the field names come from the key strings at the call sites; `Tif`, `Cloid` and the price newtype are our names.
* Not checked: GOT slot targets (to_hex_raw, the price formatter) are masked, not resolved; LSDA contents; relocation values were
  not produced by a link.

No gate is changed.

## Reproduce

```sh
p=research/work-items/RE-002-node115-p11-l4-rmp-field-writers
bash $p/build.sh work/l4f            # rustc 1.95.0, offline; under a minute
python3 -B $p/compare.py --build work/l4f
python3 tools/run_tests.py --only tests/test_node115_p11_l4_rmp_field_writers.py
```

Static analysis only; the captured node was never executed.
