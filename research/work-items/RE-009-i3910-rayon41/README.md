# RE-009 #3910 · Checkpoint receivers and Rayon scheduling

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Registry baseline `adc54fc1c17fb4d8795bd575c07a482e92eecb29`.
The disjointness check also passed at `6c8e49ef0dc774a5656a14251c907e4bd627f446`.
ELF addresses are unrebased and all intervals have exclusive ends.
Static target analysis only. The independently authored behavior test runs
on unmodified published crates. No full Storage or node acceptance claim.

## Dispatch conditions

[Earlier work](../RE-009-i3910-traits35/README.md) established 59 singleton
groups, 45 descriptors, 44 distinct visitors and 36 distinct constructors,
including the 21-word scheduler transport and the 117 possible subtrees.
This packet checks the actual fresh launch, the split budgets at each depth,
the status through the scheduler, and a second level of receiver selection.
[slots.tsv](slots.tsv) gives the state offsets, exact method pair, constructor
shape and possible depths for every slot. The labels are inferred from
[the compact checkpoint fields](../RE-009-node115-checkpoint-to-root-slots/).
Their key bytes and state displacements are checked anew. Locus uses 16
captured references, while each exchange receiver uses one state offset.

At `0x269a1b0` only a time read precedes the straight-line capture block and
allocation. On normal return and successful allocation, all 59 leading
words in the new 1,416-byte area are `0x8000000000000001`. At `0x269a7f4`
the caller passes this 59-child node to `0x2b7f5b0`. The generic leaf and
wrong-count guards return 1 and 3, respectively. Neither can reject this
fresh node. The stop byte is initially zero. The bridge gets length 59,
initial budget W, migration false and minimum one.

For an exclusive fresh launch with scoped Rayon jobs, normal returns and
a stable nonempty registry, **each slot that reaches the visit at
`0x26e16fa` has already invoked its own constructor at `0x26e1720` exactly
once**. The methods use +24 and +32 of the same descriptor. A worker
never needs a preexisting child on this path. The generic loop also
supports reuse. That difference matters for repeated tests and other
callers. Under a successful run there are exactly 59 calls of each kind.
Consequently the full-launch union still needs all 44/36 methods.

Success is byte 4. In the worker a non-4 result publishes a shared stop
and retains the error. A later branch may return 4 without visiting its
slots if it sees the stop. This gives no total chronological order. At
`0x29f9620` the join selects the left failure if present, otherwise the
right result. The first failing **visited** slot in slot order therefore
wins on ordinary return. Already started visits can continue. The call to
`0x141a250` follows only the success path. This argument excludes panics,
allocation failure, malformed receivers and external aliasing.

### Which worker can receive a slot?

The local registry lookup and the two bridge reads agree on worker TLS at
FS−0x488. A worker stays local. With a null worker and the global lookup
already complete, the fast path through `0x5bbc210` and `0x5bbde00`
leaves that null unchanged. It selects the cold injector. Reaching the
cross-registry branch would require changing a null worker into a worker
of a different registry during the lookup. A stable, successfully
initialized registry excludes that transition. The compiled cross job
is still a real address-taken function. Its existence does not show a
cross-pool invocation during checkpointing.

The root cannot terminate unsplit at W ≥ 1. The bridge halves interval
length, giving the smaller half to the left. At length one it always
consumes. Otherwise, a local budget of zero also consumes. Each other
local split passes `b >> 1`. A migrated split passes `max(W, b >> 1)`.
The injected first join sets migration on both children. Further left
calls are local. For a right job the inline execution uses the inherited
flag, while the queue callback forces true. A callback may also run
reentrantly on the original worker. A true flag alone cannot establish a
different OS thread.

| Stable W | Local, no further queued callbacks | Injected, no further queued callbacks |
| --- | ---: | ---: |
| 1 | 2 intervals | 8 intervals |
| 2–3 | 4 | 16 |
| 4–7 | 8 | 32 |
| 8–15 | 16 | 59 |
| 16–31 | 32 | 59 |
| ≥32 | 59 | 59 |

Before hitting singletons, the no-further-queue depletion depth is
`bit_length(W)` locally and two greater after injection. Migration only
extends the budget. All widths at least 32 give the same terminal tree
since no path is deeper than six. At W ≥ 32 locally or W ≥ 8 after
injection, slots 0, 7, 14, 29 and 44 terminate at depth five. They admit
**5 distinct visitors and 4 constructors**. The other 54 terminate at
depth six with **41 visitors and 34 constructors**. These sets can
overlap. [bounds.log](bounds.log) gives the narrower conditional counts
at every depth. [schedules.json](schedules.json) preserves all worker
intervals and no-stop count sets by width bucket. Of 117 subtrees, 116
can be terminal under some modeled condition, with only `[0,59)`
excluded. Recursive enumeration and an independent path-bit calculation
agree for W = 1 through 64. These are upper bounds over branch choices.
A concrete queue cannot necessarily realize every combination. No target
pool size, launch frequency or scheduler history was observed.

### Constructors and the next dispatch

[pairs.py](pairs.py) checks complete straight-line non-leaf constructors,
field pointer and length stores, child count guards, leaf buffer paths,
and concrete method and helper edges against the captured FDEs. It
crosschecks existing Rust compiler models for the generic traversal families.
The 47 internal constructors allocate 203 child positions in total.
The other 12 construct buffered leaves with 32 KiB capacity, covering nine
scalars and three timestamp-like values. [nested.tsv](nested.tsv)
describes the next level on a complete ordinary traversal. The `items`
column counts inputs to a child group, distinct from its construction
count. The first input constructs an absent child, further inputs reuse it
and an empty input group leaves it absent.

* 181 positions carry one input each, including the length and presence
  words. Slot 32 child 1 has an input whose constructor creates an empty
  children node. Its triple is `(0,8,0)` and its visitor checks length zero.
* Seven conditional positions depend on the leading discriminant. Slots
  13, 26 and 37 require a 32-bit one. Slots 28, 29 and 30 require a
  32-bit value different from two. Slot 54 requires an 8-bit one.
  A presence word follows even on the absent path.
* Fifteen positions depend on lengths. Two vectors and two ordered sets
  use the word at byte 16. Five maps each supply separate key and value
  groups, plus one deque item group, using lengths at byte 24.

The second level has 115 distinct visit entries and 70 constructor entries
plus a three-child inlined constructor. Direct calls use `-` in the
descriptor column. The two presence branches can give different call
sites for one constructor. This establishes the immediate receiver
structure, with later depths, actual item counts, semantic payloads and
writer initialization still open. [instructions.tsv](instructions.tsv)
and [ranges.tsv](ranges.tsv) preserve selected instruction bytes and
278 complete FDE extent digests.

## Independent compiler and placement evidence

Two clean, relocated offline builds on an existing Boat Linux machine used
rustc 1.95.0, LLVM 22.1.2, two crate codegen units, overflow checks,
release ThinLTO and the locked dependencies in
[rayon-user-rows](../RE-002-node115-rayon-user-rows/harness/).
[stage.py](stage.py) verifies cached archives, then patches private copies
only. It adds four inlining attributes without shifting source line
numbers. The plumbing Folder default consume_iter stays out of line.
Both registry in_worker functions and join_context request inlining.
The compiler profile retains another zip and join. [build.sh](build.sh)
captures the two whole crate objects at the linker boundary without
creating or executing a linked probe. The profile reproduces code
generation, without identifying the producer's exact flags or crate graph.

[objects.json](objects.json) contains ten whole compiler sections, their
relocations, bindings and exception data. Rust symbol disambiguators,
private labels and build path prefixes vary with location. The replay
checks all frame and instruction bytes, names modulo those labels, the
source reference graph and panic-site suffixes, lines and columns. Both
builds warned about existing static mut references in rayon-core.
[full1.log](full1.log), [differentPath2.log](differentPath2.log) and
[compiler.log](compiler.log) record the two builds and common extraction.
Scratch prefixes in Cargo output are shortened to WORK.

| FDE start | Compiler role | Length | Raw before | Equal outside RELA | RELA | Raw forecast | Candidate raw |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `0x2957750` | join | 1,272 | 1,136 | 1,128 | 36 | 1,272 | 1,266 |
| `0x2a14830` | cold job | 609 | 544 | 542 | 16 | 609 | 609 |
| `0x2a17900` | cross job | 738 | 660 | 659 | 19 | 738 | 738 |
| `0x2a18510` | right job | 562 | 494 | 494 | 17 | 562 | 562 |
| `0x29e6090` | result cleanup | 137 | 125 | 125 | 3 | 137 | existing |
| `0x29e1530` | stack cleanup | 160 | 148 | 148 | 3 | 160 | existing |

[forecast.py](forecast.py) omits those six complete windows through
alignment, their six search rows, FDEs and enclosing LSDA gaps. It uses
the explicit role hypotheses in SCOPE. These hypotheses came from
prior static inspection. The test therefore checks reconstruction
with the stated role hypotheses. The computation uses zero
and `0xcc` fills with guarded reads. Both give the same
[forecast.json](forecast.json). Two additional views in
[anchors.py](anchors.py) check assignments separately. Their observations
never feed the simultaneous forecast.

* The lower launcher calls the bridge at `0x29f9300`. Its +796 field
  points to the join and +1069 and +1239 select the two worker roots.
  The roots take the addresses of the injection jobs at +87 and +116.
  Each of those jobs calls the join. With these three omitted, the right
  job has one complete compiler match in visible FDEs and calls the same
  bridge. With the right job separately omitted, the sole matching join
  calls that bridge twice and publishes the job by LEA at `0x2957859`.
* Three disjoint [Rayon row graphs](../RE-009-i3910-rayon40/) agree on
  shared roles, including the worker and panic TLS, runtime, latches and
  private panic sites. The two TPOFF32 panic addresses differ by eight.
  The worker and lock-latch TLS are distinct. For GOTTPOFF the x86-64
  initial-exec to local-exec MOV rewrite preserves the register. PC32,
  PLT32 and GOTPCREL use the destination plus addend minus place.
* Five stack cleanups and three result cleanups match including their
  allocator and resume targets. With the three roots absent one copy of
  each has no observed remaining direct user. The simultaneous forecast
  assumes those surviving local copies serve the omitted join. All 15
  pairings were tested after reveal, with only this one equal. However,
  local linkage permits sharing. In the compiled profile the result
  cleanup is referenced by both the launch and the unrelated bulk zip.
  [code.bin](code.bin) conservatively retains compiler zeros and PLT32
  masks at join +1230 and +1254. [placed.bin](placed.bin) is the
  six-function hypothesis test only.

The four new Foundation / vendored-crates candidates total 3,181 bytes.
They go from 2,834 raw and 2,823/2,823 fixed to **3,175 raw and
3,173/3,173 fixed** after 86 independent placements. The two existing
cleanup owners stay unchanged. [comparison.json](comparison.json)
preserves raw differences, unplaced and forecast hashes, exact frame
extents and rejected LSDA addresses. [candidates.json](candidates.json)
holds the narrower comparison and two open fields. No target operand
was copied into either executable source.

All six have matching CIE bytes, full CFI and 44 matching exception rows,
324 logical LSDA bytes, 336 with alignment. The typed tables include
catch-all, cleanup and empty-specification actions. In both the cold and
right jobs a 76-byte surplus in the enclosing gap leaves 20 aligned LSDA
choices. One per job matches on reveal. These two LSDA addresses and
the corresponding FDE fields at bytes 17–20 remain conditional. Only
the four search rows, join and cross FDEs, and those two logical LSDAs
are proposed in [unwind.bin](unwind.bin), eight disjoint spans totaling
390 bytes. The shared CIE receives no claim.

The profile's bridge measures 1,248 bytes, with **61 fixed differences**
in the serial setup despite an otherwise matching split arm. Its 438-byte
worker matches the inner Locus worker outside two fields and misses the
394-byte lower worker. The existing lower worker proof remains separate.
No bytes are proposed for these contrasts or either worker root.
[controls.json](controls.json) and [receiver-controls.log](receiver-controls.log)
include wrong peer and compiler edges, TLS, count and descriptor mutations,
all 14 other cleanup pairs, 38 alternative LSDA addresses, one-bit changes
at every code and metadata bit, and explicit checks of shifted boundaries.

## Independent behavior check

[behavior.rs](behavior.rs) uses the pristine lock without staged inlining
changes. It exercises the repository's actual root_slots and visit_group
with synthetic receiver implementations, checked outer arities, a fresh
root and reuse. A separate instrumented indexed zip records no-error
worker intervals. It leaves the uninstrumented dispatch untouched.
On one pinned CPU, W = 1, 2, 8, 32 gave respectively 2, 4, 16 and 59
local intervals and 8, 16, 59 and 59 injected intervals. The 16 success
passes, 1,888 single failures and 464 paired failures passed. The harness
checks constructor order, no duplicate visits, leftmost observed failure
and retention after failure. [observed.py](observed.py) checks the entire
recorded partition against a common split history. These observations are
specific to the test harness and cannot determine the captured node's
runtime scheduling.

## Replay

Run from the repository root with Python 3.12, Capstone 5.0.7, pyelftools
0.33 and a local pinned node image. The optional overlap audit uses the
specified immutable Git revision, independent of current aggregate files.
The proposal prints JSON and never writes a registry.

```sh
p=research/work-items/RE-009-i3910-rayon41
bash "$p/replay.sh"
python3 -B "$p/owner.py" adc54fc1c17fb4d8795bd575c07a482e92eecb29
python3 -B "$p/proposal.py"
```

For fresh compiler and test validation on Linux x86-64, use an existing
rustc 1.95.0 toolchain and a populated offline Cargo cache. The commands
use the same single-core affinity and priority as the recorded runs. Set
the CPU index to an available CPU when necessary. Each build requires a
new destination. The behavior executable is the only test driver run.

```sh
mkdir -p work/rayon41
for build in full1 differentPath2; do
  nice -n17 taskset -c 6 bash "$p/build.sh" "work/rayon41/$build"
  python3 -B "$p/compiler.py" "work/rayon41/$build/root.tgz" | diff -u "$p/compiler.log" -
done
nice -n17 taskset -c 6 bash "$p/behavior.sh" work/rayon41/witness > work/rayon41/actual.log
python3 -B "$p/observed.py" work/rayon41/actual.log
```

[offline.log](offline.log) records the static replay.
[ownership.log](ownership.log) records the baseline overlap audit.
[behavior.log](behavior.log) records the separate pristine-dependency run.
