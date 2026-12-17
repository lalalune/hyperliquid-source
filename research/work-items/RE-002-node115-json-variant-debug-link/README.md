# RE-002 · Error source, struct variants and RawValue Debug

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [probe](probe/src/main.rs) retains the error trait object,
raw JSON Debug and both tuple and struct variant serializers.
The [lock](probe/Cargo.lock) includes serde_json 1.0.154 with
raw_value, preserve_order and unbounded_depth, IndexMap 2.10.0
and tikv-jemallocator 0.6.0. Upstream licenses apply. Two new
functions add 540 bytes and the existing 344-byte entry gains
35 equal bytes. Each [compiler section](source-code.bin) covers
a full FDE. The [linked bytes](linked-code.bin) match unmasked.

| ELF start | Function | Equal before | Equal after | Fields |
| --- | --- | ---: | ---: | ---: |
| 0x5c54b20 | Error::source | 53 | 53 | 0 |
| 0x5c55230 | SerializeStructVariant::end | 453 | 487 | 12 |
| 0x5c55df0 | RawValue::fmt for Debug | 309 | 344 | 10 |
| Total | | 815 | 884 | 22 |

## Address evidence

Sixteen independent compiler witnesses plus disjoint earlier
packet evidence determine addresses. No measured code or operands
participate in selection. Error Debug and Display bracket the source
method. Three vtable pairs confirm the two code pointers.
JsonUnexpected and the [FnOnce wrapper](../RE-002-node115-json-randomstate-drop-link/)
bracket the struct variant. The [map serializer](../RE-002-node115-json-ordered-map-link/)
identifies RandomState TLS, the empty map initializer, the TLS
helper and the Map drop context. The sole R_X86_64_GOTTPOFF
relaxation changes MOV into an immediate write to r15 with signed
offset −0x450. The [insert_full](../RE-002-node115-json-map-growth-link/)
match distinguishes one of three equal compiler bodies. With the
default allocator an exploratory build produced a shorter 483-byte
variant using free. Only the jemalloc build is credited.

[RawValue::from_string](../RE-002-node115-json-unbounded-raw-link/)
and three adjacent compiler methods locate RawValue Debug.
JsonUnexpected references its Display adapter. Two Arguments
formatters have identical code with distinct GOT slots, distinguished
by compiler order around the [float Display witness](../RE-002-node115-json-serde-format-link/).
The same packet supplies a disjoint expect_failed template.
The RawValue string uses the nearest of three aligned copies to
the null constant identified by JsonUnexpected. That proximity
rule and the Arguments order are inferences. DebugStruct and
DebugList anchor punctuation and the PadAdapter vtable. Five
RIP-relative LEAs in a disjoint 335-byte FDE at 0x1687270
independently check the four delimiters and table.

The [comparison](linked-comparison.json) retains 10 PC32, 7 PLT32,
4 GOTPCREL and one GOTTPOFF binding. Each displaced binding failed.
All 149 alternatives failed with 432 differing bytes. All three
shifted windows failed. All 884 individual source perturbations
failed or invalidated their relocation. The variant LSDA comparison
covers 36 bytes. Complete exception behavior, type aliases, runtime
state and the original graph remain open.

## Offline replay

Use Rust 1.95.0, Python 3.14, Capstone 5.0.7 and an offline Cargo
cache containing the locked archives. Run from the repository root.

```sh
set -e
p=research/work-items/RE-002-node115-json-variant-debug-link
out=$(mktemp -d)
CARGO_BUILD_JOBS=3 python3 -B "$p/rebuild.py" --build-dir "$out"
python3 -B "$p/rebuild.py" --objects "$out/release/deps"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) records both clean builds. Neither
the captured binary nor a generated probe was executed.
