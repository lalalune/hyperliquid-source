# RE-002 · JSON error formatting and cleanup

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [five compiler sections](source-code.bin) and [linked code](linked-code.bin)
come from the unmodified [Wave 7 probe](../RE-002-node115-rust-vendor-wave7-census/w7_serde_json_rmp_exact/)
with serde_json 1.0.154, raw_value, release optimization, overflow checks
and ThinLTO. Existing Rust and crate licenses remain in effect.
The [report](linked-comparison.json) records aliases, disjoint witnesses,
placements and controls. There are no comparison masks or trials.

| ELF start | Function | Equal before | Equal after | Fields |
| --- | --- | ---: | ---: | ---: |
| 0x5c548a0 | drop_in_place of Error | 52 | 62 | 4 |
| 0x5c54c90 | de::Error::custom | 301 | 365 | 20 |
| 0x5c55110 | JsonUnexpected Display | 246 | 277 | 9 |
| 0x5c57930 | Display via Formatter::pad | 16 | 19 | 1 |
| 0x5c57950 | Display via vtable | 16 | 16 | 0 |
| Total | | 631 | 739 | 34 |

The two error methods cover 642 earlier partial bytes. The three core
helper FDEs add 97 bytes. The 16-byte method has no compiler references
and matches directly. Its address is also the Display reference in
invalid_type. The other Display method has the same demangled name,
uses a different 19-byte body and precedes this one after alignment.

## Independent placement

* All five complete FDE extents are excluded from the witness scan.
  make_error, the ErrorImpl drop, Error Debug and ParserNumber each
  have one compatible disjoint FDE. make_error reaches the same
  ErrorImpl drop. The Error drop immediately precedes that routine.
  ParserNumber selects invalid_type from two 94-byte aliases using
  its sole GOT slot. The chosen specialization independently points
  to JsonUnexpected, the shorter Display adapter and a 134-byte
  custom method. That last routine is one of eight candidates and
  immediately follows the 365-byte custom method.
* The separate 323-byte Error Debug shares the Write and Debug vtables,
  panic message, Location and formatter slots. Compare the full
  48-byte and 32-byte vtable structures, their five function pointers
  and the Location at line 2916, column 14. Both additional format
  templates have one occurrence each.
* Four-byte `null` and `-inf` share a mergeable input section. Of 13
  aligned `null` occurrences, 0x459f48 is uniquely closest to the sole
  aligned `-inf` at 0x45a0b8. This is a placement inference. The
  consecutive nonmergeable `inf` and `NaN` literals have one joint
  occurrence. Separate compiled methods locate serde_core Unexpected,
  zmij f64 conversion, fmt::write, panic_in_cleanup and Formatter::pad
  by complete code outside their own compiler references. None of
  these witnesses earns additional credit.
* Link 16 GOTPCREL, 12 PC32 and six PLT32 fields with signed little-endian
  S+A−P. Eight-byte shifts of each binding produce 35 differences.
  All 512 alternative substitutions fail with 1,464 differences.
  Each of 739 one-bit source corruptions fails or changes the output.
  Shifting any of the five bodies by one byte fails.

## Offline replay

Run from the repository root with Rust 1.95.0, Python 3.14, Capstone 5.0.7
and an offline Cargo cache for the pinned Wave 7 probe.

```sh
set -e
p=research/work-items/RE-002-node115-json-error-adapters-link
out=$(mktemp -d)
CARGO_BUILD_JOBS=3 python3 -B "$p/rebuild.py" --build-dir "$out"
python3 -B "$p/rebuild.py" --objects "$out/x86_64-unknown-linux-gnu/release/deps"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [comparison log](offline.log) covers two separate build directories.
No captured executable or probe was run. The exact original graph, other
methods, exception tables and full data closure remain open.
