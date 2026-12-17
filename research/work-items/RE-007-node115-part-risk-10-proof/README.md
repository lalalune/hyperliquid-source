# RE-007 #3916 · part-risk-10 · two-sided flat margin ranges

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested source/reference base `03277004f0a6849323ff9bb44abe6c78e3a66f72`.
New MIT code in src/node115-margin-range. Original ELF VAs throughout.

## Question and prior work

Can the borrowed Ring preserve tag, slice addresses and original row identity
when the lower endpoint removes rows before or across the wrap? The previous
RE-007-node115-margin-range proof and input driver cover only ..=exposure.
The separate src/node115-risk-margin-table/main.rs already models the two
counts and generic SmallMap bounds. We credit that result. This change adds
two-sided selection directly to the checked no_std physical view without
building a map or losing duplicate identities. The transport stays prefix-only.
The library and three nested crates have no Cargo dependencies. The std
driver calls the library. Leaf A and B consume arithmetic inputs separately,
and position-modes still treats table choices as opaque. No new wiring claimed.

The empty #115 seed list led to work/index/node-115-fde.tsv and actual CFI.
The byte catalogue already registers both count helpers, both arithmetic
leaves and the position summary. No registered window covers 0x3cd80d0.

## Observations

offline.txt records target bytes, branch destinations, hashes, CFI offsets
and Rust results. verify.py reads three .eh_frame records, decodes their full
extents with Capstone x86-64 and walks direct branches and fallthroughs from
each entry. Calls fall through except the final indirect call at 0x3cd828c,
treated as an exit at the FDE boundary. No captured instructions run.

* 0x3cd80d0..0x3cd8292 loads tags at +0/+16 and compares endpoint words
  at +8/+24. For two tags 1, 0x3cd810a takes unsigned JB to continue.
  Otherwise that path jumps to 0x3cd81dc, storing tag 0. Other bounded
  pairs branch to that store on unsigned JA at 0x3cd812e. Tag 2 skips
  the corresponding comparison. JNO at 0x3cd813d selects flat storage
  after negation of the first table word.
* Lower tag 1 calls 0x4550ee0 at 0x3cd8184, lower 0 calls 0x45510d0 at
  0x3cd81ba. Upper 1 calls 0x45510d0 at 0x3cd81d2, upper 0 calls
  0x4550ee0 at 0x3cd81e8. Lower/upper tag 2 use zero/live length.
  Both 0x45510d0 loops compare key against query and use CMOVB then
  final ADC 0. Both 0x4550ee0 loops retain the old index on CMOVA and
  finish with query versus key and SBB -1, adding one when query >= key.
* End below start leads to tag 0. End above live leads to 0x3cd8280.
  Equal ranks zero all span indices at 0x3cd8204. Otherwise 0x3cd820e
  adds head to start, conditionally subtracts capacity, and splits only
  when length exceeds remaining tail (JA at 0x3cd822a). 0x3cd8234
  scales indices by 40. Stores at 0x3cd8257..0x3cd826a set tag 1 and
  four pointers for the first and second half-open spans.

## Interpretation and checks

For canonical tags 0/1/2 interpreted as included/excluded/unbounded,
the helpers count strictly below and through, respectively for 0x45510d0
and 0x4550ee0. On admitted sorted stable rows, ordered endpoints give
ordered ranks within live, except equal double exclusions rejected up front.
Thus the safe implementation can subtract ranks directly. None represents
tag 0, Some(empty) preserves the two backing-base addresses. Last-row
projection extends the existing host API using absolute logical end minus
one. The native range itself returns spans.

The independent linear RangeBounds::contains test covers 169 layouts
(capacities 0..7, every canonical head and live length, fixed ordered key
prefixes with duplicates and unsigned extremes) times 225 endpoint pairs.
It checks both pointer/length pairs and selected identity. Of 38,025 cases,
15,379 reject, 14,510 are valid empty, 6,200 contiguous and 1,936 split.
The verifier changes JB to JBE in memory after digest validation and checks
that the still-decodable CFG fails the branch check. A separately compiled
temporary Rust mutant uses count-through for included lower bounds and
fails on [0, unbounded). No normalization or byte-equivalence claim.

## Replay from repository root

```sh
p=research/work-items/RE-007-node115-part-risk-10-proof
mkdir -p work/r10base
git show 03277004f0a6849323ff9bb44abe6c78e3a66f72:src/node115-margin-range/src/lib.rs >work/r10base/lib.rs
rustc +1.95.0 --edition=2024 --crate-name=node115_margin_range --crate-type=lib work/r10base/lib.rs --out-dir work/r10base
# Expected E0599 on the base, excerpt in base.txt
rustc +1.95.0 --edition=2024 --test src/node115-margin-range/tests/flat_bounds.rs --extern node115_margin_range=work/r10base/libnode115_margin_range.rlib -o work/r10base/test
make doctor
make verify
rustfmt +1.95.0 --edition 2024 --check src/node115-margin-range/{src/lib,tests/flat_bounds}.rs
python3 "$p/verify.py" >work/r10-replay.txt
diff -u "$p/offline.txt" work/r10-replay.txt
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Tool versions and exact offline Cargo commands per crate are in offline.txt.
The 23 tests include the prior prefix vectors. Whole-crate cargo fmt --check
also reports pre-existing differences in tests/target_vectors.rs, left alone.
Static comparison is by decoded control flow and a linear value oracle.
There is no runtime differential or compiler identity for the 450-byte
caller. Tree dispatch at 0x3cd8166, malformed storage, panic behavior,
ABI and financial semantics remain outside this proof. Next compare an
integrated flat/tree rebuild including the tree call and relocation operands.
No new registerable byte window or gate change.
