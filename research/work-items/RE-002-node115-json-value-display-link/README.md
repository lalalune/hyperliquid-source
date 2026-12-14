# RE-002 · Value Display and serialization

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reuse the [ordered Value probe and offline lock](../RE-002-node115-json-ordered-value-link/).
The probe enables raw_value, preserve_order and unbounded_depth on
serde_json 1.0.154 with release optimization, overflow checks and
ThinLTO. Existing Rust and crate licenses remain in effect.

All five full FDEs were absent from the registry. The [compiler
sections](source-code.bin) yield the [linked bytes](linked-code.bin)
using the [placements and negative controls](linked-comparison.json).
The comparison has no masks. No measured code, field or operand
participates in address selection.

| ELF start | Function | Equal before | Equal after | Fields |
| --- | --- | ---: | ---: | ---: |
| 0x5c4fba0 | Value Display | 2,808 | 3,111 | 86 |
| 0x5c5a540 | pretty collect_seq | 2,124 | 2,324 | 55 |
| 0x5c5ae60 | compact collect_seq | 1,037 | 1,129 | 25 |
| 0x5c5c800 | pretty Value serialization | 3,183 | 3,476 | 78 |
| 0x5c5d5a0 | compact Value serialization | 2,550 | 2,800 | 65 |
| Total | | 11,702 | 12,840 | 309 |

## Independent placement

* Search only disjoint FDEs. PrettyFormatter::end_object identifies
  the preceding Display method and the preceding 529-byte Value and
  206-byte io::Error drops. The latter has 77 candidate bodies.
  Both serialize_entry variants are unique. They identify their
  respective serializers and string escaping methods. Confirm the
  complete aligned chain beginning at the two collect_seq methods
  and ending at the compact serializer. None of the nine full
  witnesses receives credit.
* The Number serializer methods lie immediately before the unique
  2,397-byte visit_map. Both compiler sections have identical
  1,203-byte inputs. Compare four unmodified disjoint intervals
  totaling 232 bytes in each 1,126-byte target. Infer the two
  specializations by compiler order and retain the alias ambiguity.
  Neither Number method is counted. The alternative placements are
  included in the negative controls.
* The end_object table anchors Display. The map and escaping methods
  independently locate four table addresses in the second cluster.
  Rebuild and verify all 284 signed relative entries across ten
  tables, checking their interior bases and code ranges. Confirm
  both contiguous literal groups and all seven ser.rs Location
  records including their shared target path, line and column.
  Preserve the length difference between source and target paths.
* true and null are four-byte elements in the same mergeable object
  section. Of two aligned true and 13 aligned null candidates, select
  the closest of each to the unique aligned -inf. This is an inference.
* Apply 174 PC32, 72 PLT32 and 63 GOTPCREL relocations. Shifting each
  binding by eight bytes causes 323 differences. All 8,139 alternative
  placements fail with 21,026 differences. One-bit corruptions at
  each compiler offset change the comparison or are rejected. Each
  one-byte body shift fails. Check unwind programs separately along
  with all 80 LSDA bytes.

## Offline replay

Run from the repository root with Rust 1.95.0, Python 3.14, Capstone 5.0.7
and an offline Cargo cache for the ordered lock.

```sh
set -e
p=research/work-items/RE-002-node115-json-value-display-link
out=$(mktemp -d)
CARGO_BUILD_JOBS=3 python3 -B "$p/rebuild.py" --build-dir "$out"
python3 -B "$p/rebuild.py" --objects "$out/x86_64-unknown-linux-gnu/release/deps"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [comparison log](offline.log) covers two separate build directories.
No captured executable or probe was run. The exact original graph, other
methods, data layout and full exception behavior remain open.
