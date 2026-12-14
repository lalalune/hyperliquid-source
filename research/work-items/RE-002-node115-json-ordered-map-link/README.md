# RE-002 · Ordered map serialization and cleanup

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reuse the [ordered Value probe and lock](../RE-002-node115-json-ordered-value-link/).
The probe enables raw_value, preserve_order and unbounded_depth
on serde_json 1.0.154 with IndexMap 2.7.1, hashbrown 0.15.2,
release optimization, overflow checks and ThinLTO. Existing Rust
and crate licenses remain in effect.

The [compiler sections](source-code.bin) produce these [linked bytes](linked-code.bin).
The [comparison report](linked-comparison.json) retains the disjoint
witnesses, references, unwind programs, 140 LSDA bytes and controls.
There are no masks or placement trials.

| ELF start | Function | Equal before | Equal after | Fields |
| --- | --- | ---: | ---: | ---: |
| 0x5c55530 | Option of Value drop | 501 | 545 | 16 |
| 0x5c55760 | Map drop | 277 | 315 | 13 |
| 0x5c558a0 | serialize_map | 305 | 342 | 11 |
| 0x5c55a00 | SerializeStruct end | 163 | 176 | 4 |
| 0x5c55db0 | fmt::Write::write_fmt | 13 | 19 | 2 |
| 0x5c575e0 | TLS get_or_init_slow | 80 | 83 | 1 |
| 0x5c596d0 | KeyClassifier deserialize | 326 | 366 | 12 |
| 0x5c59ba0 | RawTableInner drop_inner_table | 129 | 156 | 9 |
| Total | | 1,794 | 2,002 | 68 |

The first five FDEs add 1,397 bytes. The last three complete 605
previously partial bytes. No witness receives additional credit.

## Independent placement

* Exclude all eight measurements before finding 15 witnesses.
  JsonUnexpected and RawValue::from_string bound the serializer
  cluster. Resolve the TLS initializer wrapper and bucket Vec after
  the first, and the two Write methods immediately before the second.
  The Map drop section is shared with the 315-byte visitor version.
  Its local Vec reference uses the adjacent 203-byte version here.
  Both unlinked Vec bodies and all their compiler fields agree.
* The unique value/ser.rs Location at 690:30 precedes a 32-byte
  empty table referencing a 16-byte control group of 0xff. A read.rs
  Location and 48-byte Write vtable follow. Check all four vtable
  pointers and the method chain after RawValue::from_string.
* The visitor and independent wrapper have five matching RandomState
  TLS references. Check PT_TLS and use their offset of −1,104 to
  relax one MOV into r15 and one ADD into LEA in serialize_map.
  Both methods point to the same slow initializer. The direct
  getrandom destination has a unique 1,397-byte witness.
* The visitor references KeyClassifier, which immediately precedes
  IndexMap::hash. Its raw token has two possible aligned constant
  pairs. Select the closest, separated by 10,528 bytes, compared
  with 156,688 bytes for the other pair. This choice is inferred.
  Its read.rs Location matches the one beside the Write vtable.
  The target gives 570:9 and the probe gives 597:9.
* The table drop lies between IndexMap::hash and the unique
  reserve_rehash. Validate the nearby with_capacity_in method.
  Check consecutive hashbrown Locations using the visitor's
  references into the shared raw/mod.rs sequence.
* Resolve 33 GOTPCREL, 18 PC32, 15 PLT32 and two GOTTPOFF fields.
  Eight-byte shifts produce 71 differences. All 586 alternative
  assignments fail with 1,280 differences. Each compiler offset
  fails a one-bit corruption test. Each one-byte body shift fails.

## Offline replay

Run from the repository root with Rust 1.95.0, Python 3.14, Capstone 5.0.7
and an offline Cargo cache for the ordered lock.

```sh
set -e
p=research/work-items/RE-002-node115-json-ordered-map-link
out=$(mktemp -d)
CARGO_BUILD_JOBS=3 python3 -B "$p/rebuild.py" --build-dir "$out"
python3 -B "$p/rebuild.py" --objects "$out/x86_64-unknown-linux-gnu/release/deps"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [comparison log](offline.log) covers two separate build directories.
No captured executable or probe was run. The exact original graph, other
methods, data layout and full exception behavior remain open.
