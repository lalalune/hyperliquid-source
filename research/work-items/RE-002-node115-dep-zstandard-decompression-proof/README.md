# RE-002 #3929 · Legacy Zstandard Huffman decoder selection on #115

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Test base `9db3ecb8aeb997a60d0e196669550811521923cf`. This packet adds a
static verifier, its offline output and manifest. No shared changes.

## Observations

The [source link](../RE-002-node115-zstd-source-link/) identified pointer
tables by matching their vectors. The [whole dependency](../RE-002-node115-whole-dep-zstandard-proof/)
counts direct ingress. Here we withhold all five decoder vectors and
caller operands from placement. The 12 rebuilt getAllMatchesFns compressor
relocations have one ordered match at 0x64da040. Starting after that peer,
placing legacy v02 through v06 in version order with the input alignment
of 16 predicts five 24-byte tables at 0x64da0a0 through 0x64da120 in
32-byte steps. Their on-disk bytes are all zero, including the four
unused final slots. The ELF loader's relative relocation addends distinguish
the real functions.

The verifier uses the earlier source link's object and symbol identities
and code placements. It checks unlinked object section hashes, raw-equal
catalogue bodies, target hashes, indexed FDE VAs and actual PC-relative
FDE starts and ranges for the 12 peer helpers, 11 decoders and five callers.
The five caller objects differ from linked code at 18, 13, 23, 10 and 13
bytes respectively (77/1,496), all within PC32 or PLT32 fields. The five
PC32 table references agree with peer placement. The source R_X86_64_64
slots with zero addends predict consecutive R_X86_64_RELATIVE records
using the function starts. No normalization of the resulting records.

**Coordinator candidate** is .rela.dyn [0x12ead8, 0x12ebe0), 11 records,
264/264 equal bytes, SHA-256
`cde8608f0d88fa93a11fb21a923b53f2a84ffbfdcf1550178aa43c094b6227af`.
The predicted bytes are hex in [offline.log](offline.log). No overlap in
the inspected data catalogue. Registration depends on relocation-section
eligibility. No claim for zero-filled tables, padding or additional text.

## Selection and limits

At 0x62b1ca6 v02 materializes 4X6 in r9 via a separate PC32 reference.
The unsigned below branch at 0x62b1cc4 skips the table load and reaches
0x62b1cd1. Otherwise the zero-extended SETB result selects only 4X2 or
4X4. Thus even the populated third slot is unnecessary on this path.
v04 inlines selection into the block decoder and calls through memory at
0x62c3ebb. v03, v05 and v06 tail jump via rax. All four two-choice paths
exclude their null slot. The log gives the object excerpts and selected
fixups, including the timing table LEAs, and names the helper bindings.

Model derived from the pinned zstd/lib/legacy/zstd_v02.c through
zstd_v06.c decompress arrays and arithmetic. For each of 16 ratio buckets
Q = floor(16 * compressed / output), scan D256 = floor(output / 256)
from 0 through 512 inclusive. Each of 8,208 cells has a size representative.
Use the matched 384-byte algoTime array per version. Add table cost to
per-256 cost times D256, then add floor(cost/16) for 4X4 and floor(cost/8)
for 4X6. Strict comparisons prefer earlier slots. At Q=2 v02 changes
from 4X2 to 4X4 at D256=27 and to 4X6 at 29. Across the grid it selects
4X6 in 2,362 cells. Each later version retains 4X4 in those cells.
This is a bounded selector model conditional on reaching the dispatch,
without claims of frame validity, dynamic frequency or path feasibility.

The vendor inventory and build provenance JSON searches yielded no
zstd or zstandard entries. The seed list is empty. The existing locked
census enables legacy and zdict_builder, pinning zstd-sys
2.0.13+zstd.1.5.6 (crate SHA-256
`38ff0f21cfee8f97d94cef41359e0c89aa6113028ab0291aa8ca0038995a95aa`).
The rebuilt archive matches the prior SHA-256 in the log. No local
fork is needed to explain this behavior. Exact original flags, wrapper
graph, private changes elsewhere and whole-node equivalence remain open.
[Upstream license](../RE-002-node115-zstd-source-link/ZSTANDARD-LICENSE).

## Evidence

Change types: non-ui

Test results: Ubuntu GCC 13.3.0-6ubuntu2~24.04.1, binutils 2.42,
rustc 1.95.0, Python 3.12.3, pyelftools 0.32, Capstone 5.0.7.
`make doctor` passed. `make verify` failed independently in verify_packets
on the digest of ../../../src/exchange/src/perp_trade_limits.rs.
The initially missing crate was populated via
`cargo +1.95.0 fetch --locked --manifest-path "$w/Cargo.toml"` with w below.

Proof of change: rerun from root with the locked cache and FDE index.

```sh
set -e
w=research/work-items/RE-002-node115-native-libs-wave2-census/zstd2013-156
p=research/work-items/RE-002-node115-dep-zstandard-decompression-proof
cargo +1.95.0 build --offline --locked --release --manifest-path "$w/Cargo.toml" --target-dir "$PWD/work/zbuild" -j2
a=$(echo work/zbuild/release/build/zstd-sys-*/out/libzstd.a)
python3 -B "$p/verify.py" "$a" >work/zreplay
cmp "$p/offline.log" work/zreplay
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Runtime logs: [offline.log](offline.log) records the static comparison.
Swapping two real v02 decoder addends in memory changes four bytes and
fails the same vector check while preserving all slot locations and types.
No captured executable was run.
