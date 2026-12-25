# RE-009 #3910 · Archive value cleanup and precompile maps

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are ELF virtual addresses. Static comparison only. The question
is whether the linker fields of these 43 existing Storage dependency windows
can be recovered while hiding all the functions and associated exception
records together.

## Text results

All 19,832 text bytes compare equal after placement. No byte masks remain.
The original candidates already matched 19,136 bytes. They recorded 538
remaining relocation fields, including some whose bytes already agreed.
The original comparison gained 696 bytes. The intervening
[wave 5 placement](../RE-009-i3910-storage-relocations-wave5/) had already
gained 24 of them in six 1,056-byte copies. Retaining that step in the
registry gives a [revised baseline](merged.log) of 19,160 equal bytes
and 532 masks. The gain over that baseline is **672 bytes**.
It preserves 42 rust-core dependencies,
one rust-alloc dependency and every prior candidate. It adds no first-party
code or milestone credit.

| Compiler specialization | Copies | Raw equal | Fields | Placed equal |
| --- | ---: | ---: | ---: | ---: |
| Signed wire collector, 427 bytes | 1 | 385 | 11 | 427 |
| Checked block wrapper, 80 bytes | 9 | 577 | 36 | 720 |
| BlockBody, 429 bytes | 5 | 1,917 | 65 | 2,145 |
| BlockBody, 446 bytes | 15 | 5,971 | 195 | 6,690 |
| EthereumTxEnvelope, 1,056 bytes | 7 | 6,468 | 245 | 7,392 |
| Map iterator, 430 bytes | 2 | 772 | 24 | 860 |
| Map unwind guard, 411 bytes | 2 | 756 | 20 | 822 |
| Map entry slice, 388 bytes | 2 | 701 | 20 | 776 |
| **Total** | **43** | **17,547** | **616** | **19,832** |

[comparison.json](comparison.json) records each assignment, instruction
offset, raw count, hash, external witness, competing choice and range in
[placed.bin](placed.bin) or [frames.bin](frames.bin).
[offline.log](offline.log) is the static replay. [baseline.py](baseline.py)
checks the previous sources separately against their registered hashes
and the same compiler bytes outside the fields. [baseline.log](baseline.log)
includes the original equality counts before the six intermediate placements.

## Compiler evidence

[prepare.sh](prepare.sh) stages the
[archive value harness](../RE-009-node115-archive-value-ownership/),
[join probe](../RE-009-node115-archive-joins/probe.rs) and
[map probe](../RE-009-i3910-archive-cleanup/maps.rs) in scratch.
The existing harness lock predates the local node115-db dependency on
shlex 1.3.0. The first offline attempts lacked prettyplease in the
default cache, then failed the locked build after using a complete cache.
Offline Cargo metadata on the isolated copy added the path package, leaving
registry shlex in place for bindgen. The replay checks the resulting lock
digest before running the locked build. No tracked manifest or lock changed.

[rebuild.sh](rebuild.sh) uses stock rustc 1.95.0, commit 59807616e,
LLVM 22.1.2, x86_64-unknown-linux-gnu. The Cargo release build uses
ThinLTO, overflow checks, Alloy consensus 2.1.1, bytes 1.11.1 and
`-C save-temps -C link-arg=-Wl,--unresolved-symbols=ignore-all`.
Empty RocksDB and Snappy archives suffice for object extraction.
The map probe uses edition 2024, optimization level 3, overflow checks off,
two codegen units and the same rlibs. No fixture or node is run.

[capture.py](capture.py) checks complete STT_FUNC sections with the
[row linker extractor](../RE-009-i3910-row-link/extract.py).
[objects.json](objects.json) retains raw text and RELA fields, compiler
CIEs, FDEs and LSDAs. It also retains four switch labels, the compiler
diagnostic bytes and the map helper bodies. Full cross-object map and collector symbol
identities are resolved before shortening Rust hash suffixes. Anonymous
constant names use local indices. The verified FDE-to-CIE object distance
is cleared for rebasing. Linker fields remain zero until placement.
[build.log](build.log) and [capture.log](capture.log) give compiler
provenance and object hashes. [replay.log](replay.log) records a second
build in a fresh directory. Whole object hashes differ across the build
paths. Both builds produce the same extracted records. Build logs retain
selected compiler lines, including dependency warnings, and omit the
temporary directory prefix. The capture lines include the raw function
body hashes. The local Python 3.12.14 comparison and Linux Python 3.12.3
replay on the existing Boat host produced identical output.

## Independent placement

[scope.py](scope.py) uses only ELF section headers, dynamic relocation
metadata, the listed subject starts and the compiler models to begin.
It reads the search index sequentially. When the previous function ends
at a subject after alignment to 16, the next eight-byte row is skipped.
The remaining indexed records leave 45 gaps. For every subject exactly
one gap both brackets its code address between the two neighboring owners
and fits the compiler FDE length. [unwind.py](unwind.py) places the CIE
and exception references using those outside neighbors.

[verify.py](verify.py) repeats all placements with guards rejecting reads
of the 172 withheld regions. Two search images made only from intervening
text use 0xcc and 0x00 fills. Both predictions must agree before comparison.
[place.py](place.py) applies S + A − P with addend −4 to 359 GOTPCREL,
166 PLT32 and 91 PC32 fields. All 17,368 non-field bytes match unchanged.
Capstone checks the displacement forms and destinations.

[helpers.py](helpers.py) and [joins.py](joins.py) test the following
associations using only disjoint code and data.

* **Collector.** The [signed cache study](../RE-009-i3910-tx-hash/)
  supplies the five state offsets. Independent searches for the five
  state-3 stores leave 14, 10, 16, 19 and 6 candidate functions. Only
  0x176d6c0 has all five, their cold branches and five distinct initializers.
  One RELATIVE slot at 0x64e22b8 selects it. The unique signed wire
  iterator and just one of eight matching envelope vectors have no
  retained call, jump, RIP-relative LEA or RELATIVE pointer. The full compiler symbols
  connect all three signed iterator calls to a 194-byte IntoIter destructor
  identical in unplaced bytes to the earlier typed wire specialization.
  They also connect the vector to a 1,056-byte envelope specialization. The unused vector calls
  0x176fa90 twice. Caller 0x176cc20 independently binds the collector,
  converted body and header vector.
* **Map helpers.** Three sets of disjoint callers of dying_next, inner
  iterator and inner slice give nonoverlapping ranges 0x1855de6–0x2e03336,
  0x2fb32b6–0x4530353 and 0x482d656–0x5ba4c08. Each group has one outer
  iterator and one guard. Each entry slice follows a single compatible
  pair release between it and the inner slice. Fourteen map wrappers
  and thirteen pair releases test the group assignments. The equal-length
  938-byte alternative differs in 86 compiler bytes and is the one called
  by the inner iterator.
* **Block and envelope.** Within each group the 194-byte envelope
  vectors and 195-byte wrappers independently select one envelope drop.
  Eighteen wrappers agree on 0x23001a0, 0x3d85960 or 0x5b11010 by group,
  including both normal and unwind calls. Each block predicts the next
  compatible header vector. Each short block also contains one compatible
  optional withdrawal drop in that interval. A checked wrapper falls
  inside exactly one such block-to-header interval, including competing
  125-, 430- and 451-byte block forms. Eleven outside wrappers check the
  rule. Two wire-body controls use a different 637-byte element while
  sharing their header and optional releases.
* **Diagnostics.** Each 1,056-byte function has one aligned read-only
  switch table with the four compiler label offsets 40, 412, 82 and 237.
  The first matching message after that table and the same ordinal
  futex.rs line 91 column 18 location give the two data references.
  All 243 disjoint pairs of adjacent LEAs confirm the ordering of the
  30 retained message/location pairs out of 36. Five outside 330- and
  748-byte drops check the first-following message rule. Six assigned
  pairs have no outside uses. The seventh also has two uses in the
  outside text.
* **Runtime.** Six independently linked runtime and allocator bodies
  each occur once. Their RELATIVE entries are unique. Dynamic symbols
  identify memcpy and the jump slot for the unique `_Unwind_Resume` stub.

## Exceptions, controls and limits

All 3,548 FDE bytes, 2,292 LSDA bytes and 344 search-index bytes agree.
The replay validates 314 call-site records, each nonzero landing pad
and the shared 32-byte CIE at 0x103d604. At 0x29e67d0, using the next
LSDA alone predicts 0x24c380 with 28 differences. Two exact outside table
copies from 0x29e8e80 and 0x29e7d40 account for 28 leading and 48 trailing
bytes. Their landing pads are incompatible with this function. The
remaining space starts at 0x24c350. The negative is retained. Existing
registrations overlap all but six of these data records. Only the two
map iterators at 0x39403e0 and 0x5254400 have three available records
each, totaling 304 bytes.

Every compared text and unwind byte receives a one-bit corruption test,
26,016 in all. The replay rejects truncation and one-byte start shifts for
all 172 regions, 831 shifted displacements and 43 sibling substitutions.

Local ordering and the assumption that a retained helper has an observable
use are inferences specific to this image. The conservative raw reference
scan can include instruction-like bytes or miss other address forms.
Indirect dispatch remains visible in the records, including 84 payload
calls through table offset +32. The runtime table instances are unknown.
Other indirect sites use r12, rbx and the signed switch table. This
establishes individual linked sections. A simultaneous link, original
type spellings, transitive helper equivalence, runtime behavior, full
Storage coverage and whole-node equivalence remain open.

## Replay

Run from the repository root with Python 3.12, Capstone 5.0.7 and
pyelftools 0.33. Linux compiler replay requires the locked crates in an
offline cache and a new work directory.

```sh
set -eu
p=research/work-items/RE-009-i3910-value-drops
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" | cmp - "$p/offline.log"
python3 -B "$p/baseline.py" | cmp - "$p/merged.log"
nice -n 19 bash "$p/prepare.sh" work/value-drop-rebuild
```

The initial capture used `--record` on extraction and comparison.
Ordinary replay compares the stored objects and all output bytes directly.
