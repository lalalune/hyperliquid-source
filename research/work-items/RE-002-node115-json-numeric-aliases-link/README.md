# RE-002 · Numeric parser aliases

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Recover seven parse_number, eight parse_exponent and two overflow
functions. Retain the 15 [Wave 13](../RE-002-node115-rmp-serde-json-monomorph-census/)
and two [zforks Wave 2](../RE-002-node115-zforks-wave2-byte-matches/)
IDs and verify their earlier compiler slices and relocation geometry.
The [reader probe](../RE-002-node115-json-map-reader-link/) uses
serde_json 1.0.152. Identical code across versions leaves the original
revision unresolved.

## Binding evidence

Exclude every [measured interval](windows.json) until all placements are
fixed. Keep the 11 external witness records in the
[raw comparison](linked-comparison.json). None contributes new byte credit.

* Reconstruct the three external numeric functions at `0x5c515f0`,
  `0x5c52460` and `0x5c525c0` directly from the current compiler
  objects. The [earlier numeric comparison](../RE-002-node115-json-numeric-link/)
  is independent context. This replay uses none of its bindings.
* Recheck complete external parse_integer bodies from the earlier
  [Wave 2](../RE-002-node115-zforks-wave2-byte-matches/) and
  [Wave 3](../RE-002-node115-zforks-wave3-byte-matches/) compiler slices.
  Four make a direct call and three have two converging tail jumps.
  These establish all seven parse_number starts, the corresponding
  lookahead and error destinations and the parse_long_integer GOT
  slots. The adjacent decimal and exponent overflow slots select one
  of two groups. A separate 979-byte parse_long_integer witness from
  the [vendor census](../RE-002-node115-thinlto-std-vendor-census/)
  identifies the second group.
* The long-integer witness and two of the three primary witnesses agree
  on the four constants and the POW10 slot. Check the constants directly
  against compiler data, the 309 encoded powers against the pointed-to
  array and scalar negative zero against the external 167-byte function.
* The integer overflow Location anchors an ordered sequence of four
  records for de.rs lines 548, 549, 497 and 611. The next matching
  read.rs line 570 record within 16 KiB identifies the reader increment.
  Check file suffixes, line and column. For the second long-integer group,
  the external call and Location references locate the other exponent
  and its reader directly.
* In each of six ordinary parser groups, place the exponent parser
  within 4 KiB after the last integer parser. Five groups have a single
  candidate. The remaining pair at `0x1d76760` and `0x1d769f0` uses
  ascending peek_error address order. This is an image-specific placement
  hypothesis. Both compiler aliases are retained. Swapping the matching
  destinations fails the full byte comparison.

## Checks and replay

The raw comparison improves from 10,679 matching bytes to **11,528 of
11,528** with no masks. Resolve 117 PC32, 47 PLT32 and 69 GOTPCREL
fields. The 17 CIEs and unwind programs agree separately. No entry has
an LSDA. Each one-byte shift fails, as does every one-bit compiler
corruption or nonzero compiler operand. Moving each binding by eight
bytes gives 237 differences in 233 independent tests. All 9,473
alternative bindings fail with 32,963 differences.

From the repository root with cached dependencies, Rust 1.95.0,
Python 3.14 and Capstone 5.0.7 run

```sh
set -e
p=research/work-items/RE-002-node115-json-numeric-aliases-link
out=$(mktemp -d)
for n in 1 2; do
    CARGO_BUILD_JOBS=3 python3 -B "$p/rebuild.py" --build-dir "$out/$n"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) records both builds. Neither node nor
probe was executed. The error callees, other parser methods, data
layout and whole-ELF identity remain open.
