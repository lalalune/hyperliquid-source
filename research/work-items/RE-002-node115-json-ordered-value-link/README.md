# RE-002 · serde_json Value parser and ordered maps

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Use the [Wave 7 probe source](../RE-002-node115-rust-vendor-wave7-census/w7_serde_json_rmp_exact/)
with serde_json 1.0.154. Enable unbounded_depth and preserve_order
alongside raw_value in the scratch manifest. The [offline lock](ordered.lock)
keeps IndexMap 2.7.1 and hashbrown 0.15.2 and adds foldhash 0.2.0.
Release optimization, overflow checks and ThinLTO remain enabled.
Existing Rust and crate licenses apply.

The [complete compiler sections](source-code.bin) produce these
[linked bytes](linked-code.bin) using the fields, data and placements
in the [comparison](linked-comparison.json). The probe with only
raw_value and unbounded_depth emitted a 311-byte from_trait and
a 3,040-byte deserializer. Enabling preserve_order produces the
365-byte and 3,460-byte versions below.

| ELF start | Function | Equal before | Equal after | Fields |
| --- | --- | ---: | ---: | ---: |
| 0x5c4f980 | Value drop | 484 | 529 | 16 |
| 0x5c50c10 | from_trait for Value | 346 | 365 | 8 |
| 0x5c526c0 | Value deserializer | 3,273 | 3,460 | 63 |
| 0x5c53450 | Result drop | 81 | 93 | 5 |
| 0x5c53580 | Value drop | 484 | 529 | 16 |
| 0x5c57750 | recursive Value drop | 379 | 425 | 14 |
| 0x5c58760 | ValueVisitor::visit_map | 2,216 | 2,397 | 55 |
| 0x5c59190 | Value drop | 476 | 529 | 16 |
| 0x5c593b0 | Map drop | 273 | 315 | 13 |
| 0x5c5e160 | Value drop | 476 | 529 | 16 |
| 0x5c5e380 | IndexMap bucket drop | 33 | 40 | 2 |
| Total | | 8,521 | 9,211 | 224 |

Nine new complete FDEs cover 8,421 bytes. The Wave 5 from_trait and
Wave 3 recursive Value drop complete 790 previously partial bytes.
No additional credit for witnesses, data, unwinding or dispatch tables.

## Placement evidence

All eleven measured ranges are excluded before scanning for the 25
witnesses. The address reader rejects placement reads overlapping any
of these ranges. There are no masks and no linker trials using measured
operands. Validate complete unwind programs, personality references
and 724 LSDA bytes separately.

* The disjoint raw validator and ParserNumber bound from_trait. The
  raw parser and integer/decimal methods identify the error helper.
  The next FDE starts the deserializer, followed by the Result drop,
  bucket Vec, Value, ErrorCode, Value Vec and three MapAccess or
  string methods. Compare complete compiler bodies for the witnesses
  and resolve repeated copies by adjacency. The two parser error
  helper bodies remain outside the claim.
* Build all 33 relative dispatch entries from their compiler addends.
  Exactly one aligned 132-byte table in .rodata yields these targets.
  A disjoint read.rs reference anchors two consecutive de.rs Location
  records at 1434:17 and 1445:17. The target uses vendored paths with
  different lengths. read.rs is 570:9 in the node and 597:9 in the
  probe. The second read.rs record in the token deserializer locates
  the empty map with a pointer to 16 control bytes of 0xff.
* IndexMap::hash has one full match and two calls to the same write
  routine. That routine follows the Map drop, a Value drop, a bucket
  Vec and visit_map in reverse FDE order. The closest insert_full
  among three matches anchors a separate bucket drop and Value drop.
  The closest grow_one to the recursive drop among seven matches
  supplies a unique GOT slot. These two distance rules are inferences.
  Display and an io::Error drop bound another Value drop. Preserve
  all four 529-byte aliases and their different bucket Vec calls.
* The disjoint Option drop has three calls to the recursive Value
  drop and identifies the separate single bucket and the smaller Vec.
  The 240-byte Vec directly before the recursive drop is a layout
  inference. Its probe counterpart here is 203 bytes. See the
  [separate exact comparison](../RE-002-node115-json-randomstate-drop-link/).
  The 60-byte wrapper immediately before the smaller Vec supplies
  both RandomState TLS references at −1,104 and selects the slow
  initializer. Check PT_TLS bounds and relax the visitor's two MOVs
  into r14 and r13 and one ADD into LEA.
* Resolve 104 PLT32, 87 GOTPCREL, 30 PC32 and three GOTTPOFF fields.
  Eight-byte shifts of each binding cause 227 differences. All 3,904
  alternative assignments fail with 10,098 differences. One-bit
  corruptions at every compiler offset are rejected or change the
  output. All eleven one-byte address shifts fail.

## Offline replay

Run from the repository root with Rust 1.95.0, Python 3.14, Capstone 5.0.7
and an offline Cargo cache for the ordered lock.

```sh
set -e
p=research/work-items/RE-002-node115-json-ordered-value-link
out=$(mktemp -d)
CARGO_BUILD_JOBS=3 python3 -B "$p/rebuild.py" --build-dir "$out"
python3 -B "$p/rebuild.py" --objects "$out/x86_64-unknown-linux-gnu/release/deps"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [comparison log](offline.log) covers two separate build directories.
No captured executable or probe was run. The exact original graph, other
methods, data layout and full exception behavior remain open.
