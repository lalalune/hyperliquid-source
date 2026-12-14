# RE-002 · Expected-value tables for the remaining Serde visitors

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Which compiler-derived visitor sections have exactly one complete match
when the final PC32 assignment ranges over the independently enumerated
Expected-shaped tables in this ELF?

All 2,776 methods have one such assignment. All 322,823 bytes agree,
including 10,400 previously unequal positions. These replace partial
results in the existing Serde 1.0.229 censuses. No new range or data
byte is counted.

## Search and controls

1. Rebuild the three locked probes in the [defaults](../RE-002-node115-serde-core-visitor-defaults-census/)
   and [layouts](../RE-002-node115-serde-core-visitor-layouts-census/) packets.
   The [segment replay](../RE-002-node115-serde-visitor-segments/) verifies
   the object sections, field roles and the four earlier placements.
   Regenerate its unsuccessful predictions and the original 2,910-entry
   history byte for byte. Exclude 23 completed segment predictions and
   111 [ancestor matches](../RE-002-node115-serde-visitor-ancestor-link/).
2. Overwrite all 2,910 visitor bodies with zeroes in a private copy before
   constructing the [candidate set](candidate-tables.json). Search aligned
   slots in `.data.rel.ro` with an unrelocated (0, 0, 1) header and a
   relative relocation to a separate formatter FDE at +24. Apply the
   earlier formatter and printable-literal checks. Retain duplicate
   spellings and all matching addresses. The 8,259 candidate tables name
   2,247 formatter addresses and 703 distinct texts.
3. Place the single pending PC32 field for every table in ascending address
   order. Compare each complete candidate's SHA-256 with the previous
   target digest. The [report](linked-comparison.json) gives the SHA-256
   of the concatenated binary trial digests for each method. This covers
   all 22,926,984 attempts, including 22,924,208 failures. Recompare the
   unique survivor to the complete ELF FDE without any mask. Moving its
   table by eight bytes fails in all 2,776 cases. Flipping one bit at
   each byte position fails all 322,823 controls.
4. The winners use 2,597 distinct table addresses. The target digest
   selects the winner. This is a finite search for byte agreement on
   this build. It does not predict the winning table independently,
   establish a unique Rust type, or reconstruct the table data.

The [previous entries](previous.json) preserve the active candidate
and its pointer into the older compiler history. The registry references
this archive so it need not inline 2,776 nested records.

## Offline replay

Run from the repository root. Each probe retains its own license and
pinned Rust inputs. The [two runs](offline.log) used saved objects and
a clean build, respectively. No captured program ran.

```sh
set -e
p=research/work-items/RE-002-node115-serde-expected-tables-link
d=$(mktemp -d)
git show 4093a40db6d64d40736e7a71b650a34d0e4dc700:research/byte-windows.json > "$d/base.json"
git show d266a88f6b4a2bad0e6db302486b989ffdb9fd4b:research/byte-windows.json > "$d/active.json"
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" --registry "$d/base.json" --active "$d/active.json" --build-dir "$d/build"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

For an existing build, replace `--build-dir "$d/build"` with
`--deps "$d/build/x86_64-unknown-linux-gnu/release/deps"`.
