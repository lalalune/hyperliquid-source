# RE-002 · IndexMap insert_full aliases

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Use both [ordered IndexMap builds](../RE-002-node115-json-map-growth-link/).
These two previously partial Wave 5 FDEs have identical unlinked
compiler bodies to the 1,648-byte serializer specialization. Preserve
the original crate licenses. The [compiler sections](source-code.bin)
produce the [linked bytes](linked-code.bin) with no masks or linker
trials. The [report](linked-comparison.json) keeps all candidates,
operand assignments, unwind checks and negative controls.

| ELF start | Equal before | Equal after | Fields | LSDA bytes |
| --- | ---: | ---: | ---: | ---: |
| 0x1553a90 | 1,508 | 1,648 | 35 | 60 |
| 0x26f3fc0 | 1,508 | 1,648 | 35 | 60 |
| Total | 3,016 | 3,296 | 70 | 120 |

## Independent placement

* Exclude both complete intervals before any search for helper
  references. ValueVisitor::visit_map reaches the separate 1,648-byte
  FDE. That specialization independently supplies shared GOT slots
  and the common unwind target. Its two source paths identify the
  target's vendored IndexMap and hashbrown paths.
* Derive eleven source Location roles from the 2.10.0 compiler
  object. Record the two line differences from 2.7.1. Find each
  target Location by file identity, length, line and column.
  In each code neighborhood look for the nearest fully decoded
  outside FDE with a RIP-relative LEA referencing any of those
  roles. Select the nearest instance of each role to that initial
  reference. The 424-byte method at 0x15537a0 supplies one reference.
  The 991-byte method at 0x26f3be0 supplies eleven and all agree.
* Select the nearest compatible finish_grow and bucket cleanup to
  each registered start. There are 37 and 68 candidates respectively.
  The two chosen buckets each tail-call their own drop routines.
  The latter have 273 and 417 bytes, different from the JSON
  specialization. Both helper-distance and data-distance rules
  are inferences. The original generic types and those drop bodies
  remain open. No additional witness credit.
* Apply 32 GOTPCREL, 22 PC32 and 16 PLT32 fields. Eight-byte
  shifts of the bindings produce 74 differences. All 3,904
  alternative assignments fail with 12,339 differences. One-bit
  corruptions at each source offset fail or change the comparison.
  Both one-byte body shifts fail. The two IndexMap probes agree
  on every compiler byte and every field offset, kind and addend.

## Offline replay

Run from the repository root with Rust 1.95.0, Python 3.14, Capstone
5.0.7 and an offline Cargo cache containing the ordered source set
and IndexMap 2.10.0. Its crate SHA-256 is
`fe4cd85333e22411419a0bcae1297d25e58c9443848b11dc6a86fefe8c78a661`.

```sh
set -e
p=research/work-items/RE-002-node115-json-map-insert-aliases-link
out=$(mktemp -d)
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" --build-dir "$out"
deps=x86_64-unknown-linux-gnu/release/deps
python3 -B "$p/rebuild.py" --objects "$out/$deps" --alternate-objects "$out/v210/$deps"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [comparison log](offline.log) covers two clean pairs of build
roots. No captured executable or probe was run. Other specializations,
helpers, data and complete dependency identity remain open.
