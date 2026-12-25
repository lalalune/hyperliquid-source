# RE-009 #3910 · Range reader task cleanup

On Linux x86-64 node #115, four existing Foundation / vendored-crates
windows now match **1,794 of 1,794 bytes** without masks. Previously 1,516
bytes agreed before normalization. The gain is 278 raw bytes and removal
of 287 mask bytes. No code extent, data window, ownership or milestone is
added. Static comparison and offline Rust compilation only. No captured
or probe program ran.

Target SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The full [prior rows](prior.json) are from
`adc54fc1c17fb4d8795bd575c07a482e92eecb29`.

| Tokio method | Start | Prior raw | Now raw | Fields | FDE | LSDA |
|---|---|---:|---:|---:|---|---|
| Slow JoinHandle drop | `0x2b183b0` | 395 | 462 | 17 | `0x117ea20` | `0x262324` |
| Shutdown | `0x2b2eef0` | 268 | 318 | 14 | `0x11810d0` | `0x264518` |
| Core::set_stage | `0x2b316b0` | 301 | 351 | 12 | `0x118198c` | `0x264964` |
| Harness::complete | `0x2b34b40` | 552 | 663 | 28 | `0x1181fb4` | `0x264fc8` |

## The Storage caller

The range reader at `0x2a0acc0` calls `0x2b3daa0` at `0x2a0afd5`.
The constructor computes `0x64494c0` at `0x2b3db6a`, stores it at
`rsp+0x90`, and copies 256 bytes from `rsp+0x80` into the allocation in
r15. The table pointer thus sits at header offset 16. The 80-byte table contains
seven RELATIVE relocations followed by offsets 120, 32 and 48. See
[Tokio raw.rs](../../../src/net-utils/vendor/tokio-1.53.1/src/runtime/task/raw.rs)
and [the earlier producer analysis](../RE-009-i3910-indirect-dep/).

* Both constructor cleanup calls at `0x2b3dd2d` and `0x2b3dd6a` load the
  table from `[r15+16]`, pass r15 and use slot +32. The header copy dominates
  both loads and argument definitions on the local CFG including landing
  edges. All r15 definitions converge on the same allocation. These are two
  additional local receivers outside the earlier pair of cleanup sites.
* After the return the reader saves rax at `rbx+0xa8`, passes that field to
  the join poll and sets state 3 at `rbx+0xb0` on the pending path. The outer
  cleanup at `0x29e7424` uses +0xa8. The nested tail call at `0x29ec178`
  uses +0x50 then +0x58. Both reach the same slow drop for this producer.
  This inference assumes valid task ownership, an unchanged header and the
  observed construction path. Other possible receivers are outside it.
* Slot +48 confirms shutdown in the same table. There is no claim of a
  particular runtime shutdown event. The worker at slot 0 calls the
  registered [range scan](../RE-009-i3910-archive-scan-match/) at
  `0x2b23327`. Its six calls on the core at task+32 identify set_stage.
  Only one is followed immediately by a call on the whole cell, identifying
  completion. Both Rust worker models have this pattern. Their entire poll
  bodies differ from the 1,734-byte worker.

## Placement and controls

[held.py](held.py) verifies the file digest. It overwrites the four text
ranges, four index entries, four frame records, four aligned LSDA intervals
and both held-out table words and RELATIVE addends. The parser skips the
removed rows. [predict.py](predict.py) gives identical predictions under
`00` and `cc` fills. The known starts, lengths, roles and physical holes
come from previous work and neighbouring records. Earlier site reports
already name the callbacks. The replay tests independence of the operands
from those bytes. It does not rediscover every entry address.

The [first plan](predictions.json) and [frozen bytes](placed.bin) were
saved before comparison. SHA-256 of the latter is
`46ae8a8cb8c386f502b5b647f26d6df27c2594d83978221d762abcf971dee015`.
The script uses [compiler sections](objects.json) and the unplaced Rust
[point task sections](../RE-009-i3910-tokio39/tasks.json). It looks for
complete disjoint FDEs agreeing outside the respective compiler fields.
Both point witnesses, the range output, Cell and the two 80-byte drop
functions have one match each. Nineteen deallocation and nineteen abort
matches are reduced by their visible table entries. The disjoint methods
select the same Cell at `0x2ab6390`.

* The set_stage unwind helper is the saved Stage at `0x2ab3a40`. The Cell
  instead calls CoreStage at `0x2ab3bf0`. Their Rust symbols, branch orders
  and compiler sections differ. They agree on the output destructor at
  `0x2aa2690`, the allocator slot and the Arc drop slot at `0x64e20f0`.
* The 95 witness observations agree on 35 symbols. Common runtime fields
  use exact compiler names, including eight literals and eight panic
  Locations checked by suffix, line and column. Absolute paths differ.
  The 20 PC32, 15 PLT32 and 29 GOTPCREL fields use S + A − P. Six TPOFF32
  fields use −1120 plus 0 or 8. One initial-exec CONTEXT load relaxes to
  local-exec with displacement −4400. The verifier checks every encoded
  operand, GOT targets, and the unwind PLT and JUMP_SLOT.
* The [comparison](comparison.json) records the previous masks, instructions,
  raw differences, complete frames and controls. All 522 alternate bindings
  fail, with at least one per field. Flipping one bit at each of 1,794 code
  and 489 unwind or index byte positions fails. Swapping slots +32 and +48
  changes both producer predictions to the wrong method.

## Preserved unwind miss

The [first comparison](first.log) gave all four code bodies, index rows,
FDEs and three LSDAs exactly. The one-unit archive build missed set_stage
LSDA bytes 10 and 12. Its second protected call range starts at +173 for
8 bytes. The captured interval starts at +158 for 23, also covering the
Arc destructor. The landing pad remains +290.

The following selection is **post-comparison**. All four [candidate compiler
units](variants.json) existed before the first comparison. The verifier
uses only the disjoint Cell, Stage, CoreStage and adjacent FDEs to choose
among them. The one-unit and mixed builds also shorten the protected interval
in Cell, starting at +96 for 5 bytes instead of +84 for 17. The two-unit
and sixteen-unit forms match that sibling. Only 80 bytes fit between
the frames for `0x2b31510` and `0x2b31810`. The two-unit frame needs 84,
including four extra trailing zeroes. No padding is removed. This leaves
the sixteen-unit [selection](selection.json). Replacing the entire local
compiler group and rerunning placement gives the [second plan](final-plan.json)
with all four raw LSDAs exact. No code byte, binding, index or FDE changes.

## Compiler scope

[extract.py](extract.py) reads rustc 1.95.0 ThinLTO ET_REL files with
Tokio 1.53.1 from the locked [task census](../RE-002-node115-deps-wave-tasks/).
Two tables contain both previous slow-drop and shutdown section hashes.
Only the `list_or_io` table also has the 226-byte output. Its shutdown
directly names the matching completion. These three sections belong to
one compiler specialization. The synthetic output type is not inferred
as the archive type. The [archive closure](../RE-002-node115-part-vendored-crates-13-tokio-archive-stage/harness/n/src/arch.rs)
separately supplies set_stage, Cell and the Stage helpers. The Rust closure
models the reader layout and ownership, without a native database.

The one-unit archive-only build gives 473/317/674 bytes for join,
shutdown and completion. The generic census gives a 322-byte set_stage
and a 237-byte Cell. The combined library retains the archive-only misses.
Direct-module, typed-row and extra-destructor-user probes are retained
as size and hash controls. There is no claim of a single matching task
build, original type graph, full worker, allocator identity, data ownership,
whole-node equivalence or Storage completion.

## Replay

From the repository root with the pinned ELF, Python 3.12 and Capstone 5.0.7.
[Local replay](replay.log) uses the saved projections. [Linux replay](linux.log)
also reprojects all compiler objects. The 41 input hashes cover the direct
evidence, tools and selected source files, excluding the full vendor trees.

```sh
p=research/work-items/RE-009-i3910-taskslot42
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum -c "$p/INPUTS.sha256"
python3 -B "$p/verify.py"
```

The optional Linux x86-64 rebuild uses rustc and Cargo 1.95.0, GNU utilities
and offline dependencies. The recorded run used one CPU on an existing
Boat host and reused the [library inputs](library-inputs.log) from
[tokio39](../RE-009-i3910-tokio39/deps.log). The typed controls used copies
of the same pinned row sources via `ARCHIVE_ROWS`. The linker callbacks save
objects only.

```sh
set -eu
p=research/work-items/RE-009-i3910-taskslot42
t=research/work-items/RE-009-i3910-tokio39
mkdir -p work
q=$(mktemp -d "$PWD/work/taskslot42.XXXXXXXX")
export CARGO_BUILD_JOBS=1 RAYON_NUM_THREADS=1 CARGO_NET_OFFLINE=true
nice -n 17 bash "$t/deps.sh" "$q/d"
nice -n 17 bash "$t/census.sh" "$q/d" "$q/cap" tasks
for n in 1 16; do nice -n 17 bash "$p/build.sh" "$q/d" "$q/p$n" "$n"; done
for n in 1 2 16; do nice -n 17 bash "$p/library.sh" "$q/d" "$q/l$n" "$n"; done
nice -n 17 bash "$p/combined.sh" "$q/d" "$q/m1" 1
nice -n 17 bash "$p/typed.sh" "$q/d" "$q/r1" 1
USERS=1 nice -n 17 bash "$p/typed.sh" "$q/d" "$q/u1" 1
python3 -B "$p/verify.py" --objects "$q" --propose "$q/replacements.json"
```

The optional proposal uses the original full previous rows. Verify them
against the intended registry before applying. No registry write occurs
during replay.
