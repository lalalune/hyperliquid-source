# RE-002 · RawValue validation and construction

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [compiler sections](source-code.bin) and [linked code](linked-code.bin)
come from the [Wave 7 source and lock](../RE-002-node115-rust-vendor-wave7-census/w7_serde_json_rmp_exact/)
with serde_json 1.0.154, raw_value, release optimization, overflow checks
and ThinLTO. Enable unbounded_depth in a scratch manifest. Existing Rust
and crate licenses remain in effect. [Full results](linked-comparison.json)
include all fields, disjoint witnesses, exact extents and negative controls.

| ELF start | Function | Equal before | Equal after | Fields |
| --- | --- | ---: | ---: | ---: |
| 0x5c50b00 | de::from_trait for RawValue | 259 | 272 | 5 |
| 0x5c55c30 | RawValue::from_string | 312 | 343 | 10 |
| Total | | 571 | 615 | 15 |

The first FDE is new. The second completes the partial Wave 3 comparison.
The default Wave 7 probe gave a 256-byte validator. With unbounded_depth
the stack initializer stores two bytes at rsp+0x50, and alignment moves
the whitespace loop to +128. This recovers the extra 16 bytes. Both
complete FDEs match with no masks or linker trials.

## Placement

* Exclude both measured intervals before finding adjacent code or
  collecting helper references. PrettyFormatter::end_object has a
  unique 805-byte match outside its own references. Its next aligned
  FDE supplies the validation address. The caller and validator agree
  on the full compiler symbol across the two code generation units.
* The separate 1,768-byte deserialize_raw_value has a unique match.
  Its peek_error call reaches the 102-byte FDE immediately following
  ParserNumber::invalid_type. This helper remains open because its
  probe body is 207 bytes.
* The unique make_error body supplies allocator slots and
  _Unwind_Resume. Follow ParserNumber's GOT reference to select
  invalid_type from two candidates. This routine calls the 134-byte
  custom method, selecting one of eight matches. That method supplies
  memcpy and independently reaches make_error. No witness receives
  credit.
* Resolve ten GOTPCREL and five PLT32 fields with signed little-endian
  S+A−P. An eight-byte shift of each reference causes 15 differences.
  All 115 alternative assignments fail with 296 differences. Every
  single-bit corruption at each of 615 source offsets changes the
  comparison or triggers a source validation error. Shifting either
  complete FDE by one byte fails.

## Offline replay

Run from the repository root with Rust 1.95.0, Python 3.14, Capstone 5.0.7
and an offline Cargo cache for the pinned Wave 7 probe.

```sh
set -e
p=research/work-items/RE-002-node115-json-unbounded-raw-link
out=$(mktemp -d)
CARGO_BUILD_JOBS=3 python3 -B "$p/rebuild.py" --build-dir "$out"
python3 -B "$p/rebuild.py" --objects "$out/x86_64-unknown-linux-gnu/release/deps"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [comparison log](offline.log) covers two separate build directories.
No captured executable or probe was run. The exact original graph, other
methods, exception tables and full data closure remain open.
