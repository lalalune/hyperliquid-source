# RE-004 #3908 · Seeded spot price admission

Assets, Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `2bd98a268642865c6ccda5cd5cdc7fa1306d5541`. Static replay only.

## Reproduce

From repository root on Linux x86-64, use Rust 1.95.0, Python 3.12.3,
Capstone 5.0.7 and the parent ELF reader. Commands and compiler flags are
in check.sh. result.log omits the absolute checkout prefix.

```sh
p=research/work-items/RE-004-node115-order-band-source
d=$p/spot-seeded-lookups
bash "$d/check.sh"
sha256sum -c "$d/MANIFEST.sha256"
sha256sum -c "$p/MANIFEST.sha256"
sha256sum -c "$p/spot-row-probes/MANIFEST.sha256"
```

## Evidence

In ELF VA [0x3c0f840,0x3c0fb01), both multi-entry branches use
RDI and RSI from map core +56 and +64. At 0x3c0f92e RDX is the token
word loaded at 0x3c0f863. At 0x3c0fa7b it is the route's +16 word loaded
at 0x3c0f96a. Each returned RAX becomes the finder RSI. The respective
cores are state+0x58 and +0xe8. See result.log for the seed loads, calls
and 8-byte writer argument, parent records.json for the full gate, and
RE-014-u64-key-hash-115/owners.capstone.tsv for both callees. edges.py
checks all 371 and 471 bytes of the two FDEs against that export and
distinguishes four shifted seed displacements.

## Implementation and comparison

Previously packed.rs required both final hashes. The seeded Cargo feature
uses the existing MIT node115-u64-key-hash dependency for the observed
0x47172c0 -> 0x45927a0 path, only after the empty and singleton exits.
The optional dependency uses std. The default projection stays no_std.
tests/seeded.rs uses retained RAX rows 12 and 7 as independent control
tags for different token and route keys. Synthetic rows exercise admission
at 99,999,000, rejection one unit higher, and different failures when
swapping seed words in successive maps. All 41 retained hash results
matched. Seven default and eight seeded integration tests passed in
each profile, including the original price vectors. The separate parent
tree replay also passed. No captured instructions ran.

Assume consistent metadata and caller-supplied seed words. No original
pointer graph, streaming hash, compiler identity, masks, registration
or gate claimed. Next compare the perpetual gate's output stores and
floating constants against an independent compiled Rust body.
