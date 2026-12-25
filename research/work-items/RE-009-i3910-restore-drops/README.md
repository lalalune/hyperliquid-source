# RE-009 #3910 · Storage helper placement

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are ELF virtual addresses. End addresses are exclusive.
This packet asks which unresolved references in the existing restore,
listing, writer and checkpoint helper windows can be placed from other
evidence in that image. It uses static analysis only.

## Result

The previous registrations had 105 open four-byte operands in 44 functions.
Four additional functions in the requested set were already exact. The new
comparison improves 384 raw bytes in existing windows and removes all 420
bytes of remaining masks. The other 36 bytes matched even before placement.

| Group | Changed functions | Bytes | Object raw equal | Prior raw equal | Placed raw equal | Fields placed |
|---|---:|---:|---:|---:|---:|---:|
| Listing and retry formatting | 7 | 2,685 | 2,429 | 2,585 | 2,685 | 28 |
| Restore words and shlex | 5 | 2,603 | 2,416 | 2,518 | 2,603 | 22 |
| Map teardown and pattern splitting | 3 | 751 | 699 | 727 | 751 | 6 |
| Serialization | 2 | 407 | 351 | 361 | 407 | 12 |
| Rayon, concatenation, growth and row cleanup | 7 | 3,032 | 2,806 | 2,990 | 3,032 | 12 |
| Error tables and destructors | 20 | 707 | 584 | 620 | 707 | 25 |
| **Total** | **44** | **10,185** | **9,285** | **9,801** | **10,185** | **105** |

Outside the applicable masks the same three stages match 9,221/9,221,
9,765/9,765 and 10,185/10,185 bytes. Compiler objects had 241 four-byte
fields, the prior candidates had 105, and the new candidates have zero.
The 48 bytes in controls `0x14c5380`, `0x14c5590`, `0x38f5e80` and
`0x44e0800` remain in the replay streams with no replacement credit.
[Per-window records](records.json) retain offsets for all 48.

## Prediction boundary

[Inputs](inputs.json) select the prior candidates by source path, offset,
length and digest. [The baseline](baseline.bin) is their concatenation.
Each newly predicted site must be zero. The script checks original
compiler slices and preserves previously established operand values.
It does not infer source ownership from a byte match.

[The static reader](../RE-009-i3910-props-link/image.py) authenticates
the captured file, parses the index and masks all 48 functions and their
48 frame description entries (FDEs) at once. Each mask extends to the next
indexed start, including padding. Masked reads fail. The addresses of the
existing windows, index order and previous compiler registrations are
given. [The predictor](predict.py) uses remaining text, read-only data,
dynamic relocations, the PLT and compiler sections. For each new field it
writes the signed destination minus the field address minus four. GOT
references use the slot address. Local jump-table entries use the table
base and their compiler addends.

[The frozen result](prediction.json) records the candidate sets, observed
reference counts, supporting edges and per-field reasons.
[The comparison](verify.py) reproduces this result and [the proposed
bytes](placed.bin) before reading the measured bodies and FDEs. It checks
each start, complete range, hash, unchanged bytes and updated field. The
comparison is strict. A prediction failure cannot supply a replacement
value to the predictor.

## Evidence and interpretation

- Directory and file callers at `0x4468eae`, `0x38c4205` and `0x38c5836`
  reach distinct wrappers. Both wrappers use the same pair builder. The
  two subsequent String projections differ at the boolean predicate,
  which occurs twice in each loop. Two other complete String builders
  agree on all four common helpers. The inlined caller at `0x5a35f50`
  retains collection, insertion, stable sort, bulk append and both cleanup
  paths. Its pair of cleanup calls distinguishes otherwise repeated
  compiler bodies.
- [The first prediction](initial.log) failed at `0x150bad0+0xae`. A unique
  173-byte match for the freshly built `io::Error` destructor selected
  `0x15dd590`, differing in two relocation bytes. [The next independent
  regular-file predicate](../RE-001-node115-foundation-listing/README.md)
  has the same metadata call as the directory mapper and two calls with
  that destructor type. Both calls reach the 209-byte variant at
  `0x150c590`. The separate inlined pair caller reaches it too.
  [The predicate input](predicate.json) retains compiler bytes and operand
  names without measured destinations. [The negative replay](negative.py)
  preserves the failed hypothesis and its exact result hashes.
- A disjoint Debug list supplies its opening and closing brackets.
  Three full compiler copies reference `Duration`. Only one participates
  in the required 8-byte, alignment-8 trait table. This uses the
  [minimal retry profile](../RE-009-node115-checkpoint-retries/README.md)
  alongside the exercise profile, which emits a shorter element formatter.
- The [restore probe](../RE-009-node115-restore-directory-copy/README.md)
  reaches shlex. Compiler literals form a unique five-string sequence.
  Rust Location records agree by file and line/column after substituting
  the target vendor prefix. The Debug spelling `Nul` is inferred from
  string pooling. Of five occurrences, four continue as `NulError` or
  `Null`. Other choices depend on local code placement, including the
  unreferenced matching reserve immediately preceding quote.
- Nine 16-byte drop functions have six possible LazyLock bodies. Their
  trait tables share method pairs with other destructors. For each
  function at least two exposed destructors agree on one body. The two
  six-pointer error constructor tables bind their borrowed and boxed
  accessors. Message errors also use a shared downcast TypeId and a
  nearby 24-byte borrowed table preceding the 80-byte boxed entry.
- The EVM cleanup at `0x38fe5f0` and an exposed descriptor cleanup agree
  on the directory map composition. The Arc slot, two iterations and
  guard restrict the choice among eight guard matches. A separate
  checkpoint scan helper uses the only unreferenced matching core
  pattern location.
- All five compiler jump-table addends point back to the MessagePack
  formatter. Its two Display helpers form an adjacent pair near the
  formatter. For the other writer a numeric sibling and the following
  serializer agree on their shared calls and panic operands. Of five
  943-byte functions using the same reserve eight times, one starts with
  the required memcpy.
- Each [checkpoint scanner](../RE-009-i3910-checkpoint-placement/README.md)
  is reached from a million-row constructor. Its full and tail calls
  agree on one fold. Those unmasked folds identify the three withheld
  dispatchers. Each [Rayon bridge and consumer](../RE-009-i3910-rayon-link/README.md)
  has a unique complete compiler shape outside these windows, and the
  bridge calls the corresponding consumer.

| Role | External fold | Withheld dispatcher | Predicted bridge | Consumer |
|---|---|---|---|---|
| Account | `0x3d4be10` | `0x3d9c4c0` | `0x3ebe630` | `0x43d79b0` |
| Contract | `0x3d4bb90` | `0x3d9d480` | `0x3ec15a0` | `0x43d7720` |
| Slot | `0x3d4c090` | `0x3d9da90` | `0x3ebe950` | `0x43d7470` |

The fold callers are outside this group. This establishes the dispatcher
operands conditional on those callers. It leaves open a joint layout
prediction in which the folds are also withheld. Eight exposed collection
siblings agree on the concatenation pair. Both adjacent grow wrappers call
the same finish helper. The slot cleanup wrapper reaches the vector loop,
whose compiler relocation names the single other registered release-row
model. [Those models](../RE-009-i3910-slot-vector-release/README.md)
still require different enum profiles. The row is 56 bytes in one and
53 in the other.

Several decisions use compiler shape, adjacency, sibling consensus and
lack of a detected external reference. The reference scan recognizes
indexed direct calls, jumps and selected RIP-relative uses. Indirect and
unindexed uses can escape this scan. Agreement against the fixed image
supports these placements, with no general guarantee of linker order.
This packet adds no separate data, unwind or new body ranges. It does
not establish one build of all functions, execution equivalence, complete
Storage coverage or a milestone gate.

## Reproduction

Run from the repository root on Linux x86-64 with the authenticated
`artifacts/node/115/hl-node`, Python 3.12, pyelftools 0.33 and Capstone
5.0.7. The files under [support](support.json) and the compiler inputs
are checked by [sources.py](sources.py). The first command replays the
archived graphs. The alternative second command also rebuilds into a new
directory, which must not already exist.

```sh
p=research/work-items/RE-009-i3910-restore-drops
bash "$p/replay.sh"
bash "$p/replay.sh" "$PWD/work/restore-drops-cold"
```

[Build](build.sh) exports only the required paths from
`9eea34cf5015d8a1707e4c6096dbd29160cc1e22`. It uses the existing six
probe crates and the separate shared-generic listing build. Cargo runs
offline with one job and rustc 1.95.0. Three copied manifests refer to
the additional vendored shlex path. Cargo metadata refreshes their
scratch locks. The [build log](build.log) retains the complete diffs and
verifies all six lock hashes before locked builds. The machine used an
existing allocator archive through `JEMALLOC_OVERRIDE` with SHA-256
`57270df0b2d6cc7a21134ed97127ab92fe71f09d1dabf9d64e40f3fa244c03c2`.
The optional fresh build requires a populated local Cargo cache.

[Capture](capture.py) follows compiler ELF relocations from 25 supported
roots. Remaining roles reuse existing pinned reconstruction and compiler
evidence. The second extraction changed filenames, symbol hashes or section
IDs in eight graphs. [The replay](rebuild_check.py) follows the edges
from each root and checks complete section bytes, graph topology, ELF kinds,
positions and addends, then feeds the fresh graphs through the predictor.
Neither the captured node nor any linked probe is executed.

[Verification](verify.log) covers all 96 blocked reads, six ambiguity
controls, one low-bit mutation per newly exposed byte and one opcode
mutation per subject. See also the [cold replay](rebuild_check.log),
[rejected layout](negative.log), [source checks](sources.log) and
[original registrations](registration.log).
