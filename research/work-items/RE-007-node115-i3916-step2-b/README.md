# RE-007 #3916 · Which return word can the mark fold trust?

Linux x86-64 node #115, component `risk`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Original base `73eb63e2fdfedda0ee6f19f0279163ceaad502af`. MIT. Non-UI.
Addresses below are original ELF VAs with exclusive ends. Static target
inspection and offline execution of independent Rust only.

**Result.** The existing logical adjustment has two nonzero side fields.
Using that layout directly for the optional result makes rustc 1.95.0
test word **+16**. The callee at `0x44d9060` can return after clearing
only **+8**. This packet connects actual Rust impact walks to pricing
and the Rayon caller at `0x24e5e57`. A one-field type change at the
boundary recovers the target load and the producer's absence-only store.
Both layouts pass the same 17 end-to-end cases when compiled as a pair.
Three initialized-buffer witnesses distinguish them across the #115 edge.

## Scope and overlap

The initial registry listed [636 vs 647 bytes](../RE-007-node115-risk-mark-collect/)
for this fold and 565 vs 808 for its parent. The shared checkout advanced.
Commit `9187f499dda715457fd504e31bae0d12a50c0d61` supplied the
[registered owned fold](../RE-007-risk-mark-115/) with a synthetic quote.
A scan of the live root and 1,053 shards found that one fold row and the
parent and join extent mismatches. The final recheck across 1,055 shards
still found the registered fold, a 565/808 parent and no comparison
overlapping the pricing FDE. The seed catalogue was empty.
The [earlier paired packets](../RE-007-node115-i3916-pair-a/) cover spot
selection and [margin unwind](../RE-007-node115-i3916-pair-b/). The joins
belong to worker A. The optional placement below replaces only the existing fold row.
No helper credit, component gate or source-tree edit is proposed here.

The [fold unwind](../RE-007-i3916-risk-ownership-fold-unwind/) establishes
the cleanup ownership. [Risk pricing](../RE-007-node115-part-risk-46-proof/)
models a lazy pair of side results. [Native premium](../RE-010-i3919-exchange-rebuild-native-premium/)
has external impact callbacks. [Exchange output](../RE-010-node115-part-exchange-06-proof/)
checks initialized words separately and leaves the caller integration open.
The new question is whether the real arithmetic can feed the identical
caller, and what the incorrect second-side marker reads on the next asset.

## Reproduce

From the root on Linux x86-64 with installed Rust/Cargo 1.95.0, a C
toolchain, make, Python and Capstone 5, run

```sh
p=research/work-items/RE-007-node115-i3916-step2-b
w=work/i3916-step2-b
mkdir -p "$w"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" > "$w/replay.log"
cmp "$p/offline.log" "$w/replay.log"
```

[verify.py](verify.py) pins one CPU and one Rayon worker. Cargo builds
Rayon 1.10.0, rayon-core 1.12.1 and tikv-jemallocator 0.6.0 from the
frozen [mark-collect lock](../../../src/node115-risk-mark-collect/Cargo.lock)
and its vendored paths. CFLAGS are `-g0 -O1`. The first dependency build
takes several minutes. Its logs stay in the scratch directory. Rustc
compiles [funding](../../../src/node115-funding-premium/lib.rs) as an
edition-2024 rlib and the two probes as edition 2021, opt-level 3,
overflow checks, v0 names, 256 codegen units, default local ThinLTO,
saved objects and native link. The two builds use separate temporary
directories and share the locked dependency cache. The verifier records
source hashes, checks the historical caller hash without consulting
current HEAD or mutable registries, and compares the regenerated JSON.
`--emit` writes records to scratch for review. Initial inspection used
GNU objdump 2.47 with `-d -Mintel --no-show-raw-insn` and the FDE ranges
below. Tested on Python 3.14.10, Capstone 5.0.7, GCC 16.2.1, Cargo
f2d3ce0bd, rustc 59807616e and LLVM 22.1.2. The vendored rayon-core
static-mut and allocator check-cfg warnings remain.

## Evidence

[records.json](records.json) contains the unmodified compiler bytes,
target fold bytes, placement, object relocations, selected target
instructions, caller and producer markers, complete helper objects'
function bodies, fixture input/output and controls. [offline.log](offline.log)
retains the check results.

* `0x29f9d9f` calls `[0x24e5d00,0x24e5f87)`. At `0x24e5e4c` RDI points
  to rsp+0x10. The call uses RELATIVE slot `0x64e5f70` to reach
  `[0x44d9060,0x44d9504)`. The result test at `0x24e5e5f` reads rsp+0x18.
  Zero selects the saved raw oracle in R13. Otherwise the fold copies
  the double at rsp+0x10. The output stride is 24, with full ID, tag,
  then payload. Tag 1 means oracle and tag 0 means computed.
* At `0x44d91ec` and `0x44d9201` the target calls `0x46a6370` for
  book+0xa8 and book+0xc8. Either miss sets up RCX zero and R12D eight
  for the common store at `0x44d946c`. Zero reference takes the same
  store. Success writes the fraction and first impact then uses offset
  16 for the second impact. A computed zero is a present result.
* The fold reuses **those same 24 bytes** at `0x24e5e89` and
  `0x24e5e92` for capacity, pointer and pre-append length. The increment
  at `0x24e5ed6` goes to rsp+0x40. The checker follows the spare-capacity
  branch via `0x24e5ea9`, the back edge to `0x24e5d42`, empty exclusion
  tree and successful bounds checks up to the next call. It checks
  intervening stack writes for overlap. Heap and folder storage are
  separate from that stack temporary. Growth `0x59621c0` picks four
  slots from zero capacity and writes the new capacity at `0x5962209`
  on success.

[reuse.rs](reuse.rs) supplies initialized scratch to the existing
`premium_into`. A two-level bid takes one lot at 120 and one at 140
under target notional 300, so impact is 130. The other impact is 100.
A second row with impacts 100 and 100 gives a present zero. The next
scratch tuple is then (4, opaque pointer, 1). Only the middle word
is cleared on absence. The pointer placeholder is never dereferenced.
The three absent returns are all (4, 0, 1).

| Third row | Target tag and payload bits | Reading +16 instead |
| --- | --- | --- |
| Missing first side | 1, 200 | 0, 4 |
| Missing second side | 1, 18446744073709551615 | 0, 4 |
| Zero reference | 1, 0 | 0, 4 |
| Valid zero premium | 0, 0 | 0, 0 |

This is an initialized-word comparison on a single leaf. The alternative
reader is applied only to the explicit buffer. No incompatible Rust types
are passed across an actual native call. The Rust Rayon run independently
checks the same sequences as part of [fixtures.rs](fixtures.rs). Its
partitioning is outside the single-leaf premise.

## Implementation and comparison

[px.rs](px.rs) passes both logical book views to the established impact
walk. It calls the existing `Pricing::adjustment` and keeps the first side
as NonZeroU64 while exposing the checked second as u64. The compiler can
use only the first as the Option marker. [fold.rs](fold.rs) uses a Vec
drain, full-ID skip, separately compiled book accessor and a shared growth
specialization. The checks resolve the linked probe's own caller to quote,
quote to adjustment, and both impact calls to the linked funding walk.

Two builds agree on 58 emitted objects. The control with both nonzero
fields changes exactly one fixed caller byte at +0x163 from 0x18 to
0x20. Its 111-byte adapter also writes absence at +16. The corrected
115-byte adapter translates logical +16 to external +8. Its adjustment
specialization occupies a separate 979 bytes. These are separate compiler
functions with full extents and RELAs recorded. Neither constitutes a
complete match for the 1,188-byte target pricing function. No truncation,
combination or aligned accuracy score is used for the producer.
Removing the exported book boundary produces a 649-byte caller with one
merged bounds call and four exception rows.

The **previously registered** fold is preserved at 616/647 bytes raw,
615/615 outside eight four-byte fields, 647/647 after placement. Five
GOTPCREL, two PC32 and one PLT32 fields all have addend −4. Destinations
come from the earlier call record, two checked diagnostic addresses and
the unwind PLT. No further masks. The 84-byte FDE and shared 32-byte CIE
agree after placement, and the 33-byte exception table agrees raw.
All 615 fixed-byte flips and eight redirected destinations fail. The
diagnostic source paths and line numbers differ and are recorded separately.
This conditional placement assumes observed layout. No independent linker
prediction or new byte credit follows.

## Independent placement check

[placement.py](placement.py) checks the same compiler body using only
disjoint references for its eight operands. Run this after the ABI replay.

```sh
python3 -B "$p/placement.py" > "$w/placement.log"
cmp "$p/placement.log" "$w/placement.log"
```

The script verifies #115 then blanks the entire fold in memory before
decoding any donor. The two 1,446-byte funding collector FDEs at
`0x5b34d90` and `0x5b39440` agree on all five indirect calls and the
unwind stub. For the two diagnostic roles it enumerates RELATIVE-backed
Location records matching their original paths, lines and columns. It
looks for the ordinary seven-byte RIP-relative LEA into a 64-bit register
in the remaining text. Each witness in [placement.log](placement.log)
is decoded from the start of a disjoint FDE.

* Of three matching book records, the nearest such references before
  and after the fold both point to `0x6437528`.
* Of eleven matching oracle records, ten have outside witnesses. The
  remaining record `0x6431400` is also the only one strictly between
  the two records referenced by the nearest flanking LEAs.

The diagnostic selection assumes local ordering and that the one
otherwise unused oracle copy belongs to this fold. This is a conditional
placement on the #115 layout. It does not prove those rules apply to
other functions, builds or alternate reference encodings.

[placed.bin](placed.bin) comes from the SHA-pinned 647-byte unplaced
Rust body in [the earlier build](../RE-007-risk-mark-115/bodies.bin),
also reproduced byte for byte by the new ABI build. After placement
the script checks the held-out bytes and the new compiler RELAs.
All 647 bytes agree without masks. Six shifted calls and all twelve
alternate diagnostic bindings fail. The [optional replacement](placed-candidates.json)
retains the [previous row](prior.json) from the registry at
`7567116b5c963cc54b1dd307da9224746e5f5a35`, including its older
extent mismatch. This changes 616 to 647 raw equal bytes within one
existing vendored Rayon window. The pricing producer stays unmatched.

## Limits

The connected path assumes default notional, six decimals, stable metadata,
synthetic ordered levels and valid terminating links. Physical book storage,
override lookup, diagnostics, zero-reference global effects, faults,
scheduling and exact producer identity remain open. No captured execution,
private inputs, network or hosting queries. Shared repository checks belong
to the coordinator. Next test the singleton override at `0x44d914d` with
the same physical return boundary and two different impact thresholds.

Records note (2026-12-24): hashed symbol names and object digests in
[records.json](records.json) depend on the checkout path, because Cargo hashes path
dependencies by absolute path. verify.py therefore checks records.json without the
symbol and object_sha256 fields; every other field, including source bytes and
placed bytes, must reproduce, and offline.log must still compare equal.
