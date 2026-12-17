# RE-002 · JSON source locations in global_constants

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Resolve all twelve outstanding PC32 fields in the two remaining
[RE-015 #3909](../RE-015-i3909-cgu-reloc-placements/) partials.
Preserve the original [Wave 4](../RE-001-node115-first-party-wave4-consolidation/)
compiler slices, the previous placement records, both target intervals
and their separate attributions.

| Start | Attribution | Compiler | Prior | Linked |
| --- | --- | ---: | ---: | ---: |
| 0x1773070 | First-party AwsName::deserialize | 3,872 | 3,912 | 3,924 |
| 0x17771b0 | Vendored serde_json deserializer | 3,348 | 3,547 | 3,583 |
| Total | Two functions | 7,220 | 7,459 | 7,507 |

The previous registry label at 0x17771b0 says deserialize_ignored_any.
Both compiler records identify deserialize_struct, consistent with
the formatter for `struct StaticConfig`. The probe uses the
[locked constants harness](../RE-002-node115-constants-json-errors-link/)
with serde 1.0.229 and serde_json 1.0.154. The prior RE-015 harness
locked serde 1.0.230. Their symbol hashes differ. Check the common
symbol stems and require complete, identical unlinked machine code.
Exact vendor and compiler inputs remain unresolved.

## Placement

Exclude both FDEs before placing any new fields. Use the 65 previously
resolved fields as pinned inputs. Validate their kinds and addends,
regenerate both full partial byte strings from the fresh compiler
objects and retain the old raw counts. The [report](linked-comparison.json)
includes the original records and complete new layout.

* The last two relevant sections of compiler unit 0 and the first
  twelve contiguous data records of interest in unit 1 give a
  360-byte sequence of eleven 24-byte source locations and three
  32-byte Expected tables.
* Search .data.rel.ro for the compiled de.rs line 1882 column 17.
  Seventeen candidate offsets have the preceding pointer relocation.
  Exactly one full sequence matches all file suffixes, column numbers,
  de.rs lines, adjacent Expected tables and pointer identities. Verify
  all three external 25-byte formatter bodies including their exact
  strings. Neither one-record shift passes.
* Preserve the source discrepancy. The public serde_json source
  references read.rs line 597 column 9. Both vendor records give line
  570 column 9. The crate paths have different lengths. Two identical
  target records at 0x64112b8 and 0x6411378 are distinguished by the
  surrounding units. Substituting the other record fails at all four
  read.rs sites. All remaining fields reference de.rs.

## Results

All **7,507 bytes** agree without masks after 35 PLT32, 21 PC32 and
21 GOTPCREL placements. Both CIE and FDE comparisons and both exception
tables (36 and 144 bytes) pass. One-byte start shifts fail. A bit flip
at each source offset fails comparison or invalidates an operand.
Moving each destination by eight gives 79 differing bytes across
77 trials. All 994 alternate bindings fail with 2,596 differences.

## Offline replay

Use Rust 1.95.0, Python 3.14, Capstone 5.0.7 and the cached crates
for the locked constants harness.

```sh
set -e
p=research/work-items/RE-002-node115-constants-json-locations-link
export CARGO_BUILD_JOBS=2
d=$(mktemp -d)
python3 -B "$p/rebuild.py" --build-dir "$d/build"
python3 -B "$p/rebuild.py" --objects "$d/build/target/release/deps"
python3 -B research/work-items/RE-015-i3909-cgu-reloc-placements/rebuild.py --check
python3 -B -m unittest tests.test_constants_i3909_cgu_reloc_placements_115 -v
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) compares three retained build roots
and checks the existing partial packet. Neither probe nor node was
executed. This evidence covers two existing functions. Full crate
identity, remaining embedded code and whole-ELF equivalence stay open.
