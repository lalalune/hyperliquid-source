# RE-009 #3910 · Tokio point-task cleanup and archive Poll

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis and offline Rust compilation only. Neither the captured node
nor any probe executable ran.

Four existing Foundation code windows now compare **3,025/3,025 raw bytes**
with an empty mask. The prior comparison was 2,560/3,025 raw and qualified
with 469 masked bytes. The same four extents gain 465 equal bytes. This adds
zero new code or data coverage. Ownership, prior candidates, dependency
identifiers and historical labels stay intact.

| Storage dependency | Start | Bytes | Prior raw | Fields | FDE | LSDA |
|---|---|---:|---:|---:|---|---|
| Tokio slow JoinHandle drop | `0x2b1cbc0` | 674 | 563 | 27 | `0x117f414` | `0x262af4` |
| Tokio Harness completion | `0x2b39490` | 900 | 745 | 38 | `0x1182640` | `0x265634` |
| Tokio cancellation | `0x2b31de0` | 547 | 440 | 26 | `0x1181ac4` | `0x264a74` |
| Poll of the nested archive result, drop glue | `0x2ded1b0` | 904 | 812 | 24 | `0x11ac898` | `0x284d98` |

## Reproduce

Run from the repository root with the pinned node, Python 3.12 and Capstone
5.0.7. The first pass reads the saved ET_REL projections. [replay.log](replay.log)
records the result. The output comparisons are deterministic across both
hosts tested.

```sh
p=research/work-items/RE-009-i3910-tokio39
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum -c "$p/PINNED.sha256"
python3 -B "$p/verify.py"
```

The optional fresh-object pass requires Linux x86-64, rustc and Cargo 1.95.0,
LLVM 22.1.2 as shipped with this compiler, GNU utilities and the repository's
vendored dependencies. [rebuild.log](rebuild.log) records the check with
all compiler inputs on Linux. The build used one CPU, one Cargo job and
nice 17 on an existing Boat host. The verifier can also accept either
`--tasks` or `--probes` separately.

```sh
set -eu
p=research/work-items/RE-009-i3910-tokio39
mkdir -p work
scratch=$(mktemp -d "$PWD/work/tokio39.XXXXXXXX")
export CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true RAYON_NUM_THREADS=1
nice -n 17 bash "$p/deps.sh" "$scratch/d"
nice -n 17 bash "$p/census.sh" "$scratch/d" "$scratch/capturetasks" tasks
for mode in poll niche1 typed1 buffer1 2 1-215
do
  output="$scratch/final$mode"
  nice -n 17 bash "$p/build.sh" "$scratch/d" "$mode" "$output"
  find "$output" -maxdepth 1 -type f ! -name '*.rs' ! -name 'probe.probe.*.rcgu.o' -delete
done
python3 -B "$p/verify.py" --tasks "$scratch/capturetasks" --probes "$scratch"
```

`--export DIR` writes the three recomputed outputs to an existing directory
instead of comparing to the recorded copies. `--propose FILE` is only for
the original registry state. It checks the complete previous rows and writes
a separate proposal. The replay itself works after registration.

## What the compiler supplied

* [deps.sh](deps.sh) uses the existing locked
  [task census](../RE-002-node115-deps-wave-tasks/Cargo.toml) and its
  jemalloc ABI adapter. It compiles Tokio 1.53.1 with two codegen units,
  using Bytes 1.12.2 in that graph. [census.sh](census.sh) gives rustc
  the same library and a one-unit ThinLTO driver. A linker callback only
  preserves the ET_REL files. [project.py](project.py) extracts whole
  STT_FUNC sections, RELA records, frames and referenced Rust data.
  The two earlier unlinked SHA-256 values identify the generic sections.
  Four pairs have the same code, field layouts and unwind information.
  [tasks.json](tasks.json) records all four and selects the first by sorted
  Stage and Cell symbols. Its concrete census task uses an I/O output.
  No inference of the original archive types follows from that selection.
* [build.sh](build.sh) separately builds [model.rs](model.rs) and
  [probe.rs](probe.rs) with the same Tokio library and the
  [maps36 adapter](../RE-009-i3910-maps36/adapter.rs). In `niche1` the
  leading Option gives a 992-byte Row, inner Result and outer Result with
  JoinError, all checked at compile time. Its 547-byte cancellation matches
  the [earlier 1.52.3 section](../RE-002-node115-part-vendored-crates-13-tokio-cancel-task/census.json)
  byte for byte before placement. The historical label documents that build.
  The fresh compiler for cancellation is **1.53.1**.
* For `poll` the Rust probe uses the
  [archive row and its users](../RE-009-node115-archive-poll-drop/harness/src/main.rs)
  with the separate Bytes 1.11.1, anyhow 1.0.86 and once_cell 1.21.4
  dependencies. Eight codegen units yield the 904-byte drop and the other
  typed cleanup sections recorded in [probes.json](probes.json). This is
  a probe of nested Poll destruction. It does not perform database reads.
* [deps.log](deps.log), [tasks.log](tasks.log) and the six `final*.log`
  files record real compiler and input or output hashes. The absolute
  scratch prefix in Cargo output was shortened to `/src`. The pin list
  covers the observed evidence, tools, direct inputs and selected vendor
  sources. It is not a manifest of the entire dependency tree.

## How the operands are selected

[verify.py](verify.py) verifies the digest, overwrites all four text extents
together, removes their FDE entries and clears the corresponding FDE and
LSDA ranges before prediction. It repeats with fills `00` and `cc`.
Each pass returns the same [predictions.json](predictions.json) and code.
The known extents, selected probes and role hypotheses come from earlier
analysis. The test measures independence from the four bodies' operand
values at replay. It is not a prospective unseen-sample experiment.

[sources.py](sources.py) retains only compiler data for placement, including
prior unlinked sections, relocation offsets and types. It checks all four
fresh unlinked bodies against their historical Rust sources. The previous
resolved operands and target digests are excluded from the placement
inputs. [place.py](place.py) searches other complete FDEs by length and
equality outside their own compiler fields, then decodes their displacements.
All candidate lists, accepted and rejected observations, signed values
and root compiler symbols are retained. The only writes to a fresh root
are 115 four-byte fields and three register-preserving initial-exec to
local-exec relaxations. PC-relative fields use S + A - P. The two TLS
symbols use displacements -4400 and -1120 with the local panic flag at
-1112. No target bytes supply the instruction stream.

### Task graph

* The unique 747-byte factory's displacement at +196 selects `0x6449510`.
  Seven relocated pointers agree with the compiler's slot order and
  [Tokio raw.rs](../../../src/net-utils/vendor/tokio-1.53.1/src/runtime/task/raw.rs).
  Slot +32 names the withheld JoinHandle drop. The final words give
  trailer, scheduler and ID offsets 1056, 32 and 48. The 1681-byte worker
  `0x2b2be60` and 200-byte shutdown `0x2b2ea10` independently select both
  cancellation and completion. Worker, factory, output, shutdown, abort,
  deallocation and Cell references converge on the 236-byte Stage
  `0x2ab3c40` and 209-byte Cell `0x2ab7290`.
* Join peers `0x2b18da0`, `0x2b1b1a0`, `0x2b1c0d0` and completion peer
  `0x2b38450` agree on common runtime and panic records. Their own Stage
  and Cell targets are negative controls. The worker independently supplies
  the shared bindings needed by cancellation. The verifier checks
  `memcpy` via GLOB_DAT and `_Unwind_Resume` via the PLT and JUMP_SLOT,
  and follows the other GOT bindings to text or the global panic counter.
  The two allocator adapters use different spellings of the size-aware
  deallocation API. The disjoint users select `0x64df4a0` pointing to
  `0x635de30`. This comparison leaves allocator implementation identity open.
* The worker passes the task plus 32 to cancellation and the task itself
  to completion. Their observed Stage accesses at +24 and +56 respectively
  agree. The copy count is 1000. Join and completion also pass a size of
  1152 on their task deallocation paths. The join poller `0x2e4b3d0`
  initializes its stack Poll with tag 4, calls through slot +24 and copies
  992 bytes. Both destructor calls pass the local at stack offset 24.
  Four direct Storage edges agree with the
  [frozen incoming records](callers.tsv). They are precisely the dependency
  rows with a target in the four addresses above, selected before registration
  from `RE-009-i3910-storage-integration/edges.tsv` at SHA-256
  `790c6766aaf34cbfa30f9e9b0a22d22d8c7e64c0b5df5258a126a8bf81a0a4c3`.
  The verifier compares each field against the disjoint compiler callers.
  The slow join drop has separate indirect evidence.

### Archive cleanup

Worker, Stage and output references independently locate the 792-byte
inner Result destructor `0x2a978d0`. Its decoded calls select the shared
receipt, system, B-tree and slice destructors. The local BlockBody follows
from five outside compiler families. The 1290-, 995-, 96-, 80- and
216-byte carrier pairs select just one of five 429-byte candidates,
`0x2de7700`. The inner Result's 446-byte helper remains an alternative.

For the three local unwind helpers, equality outside fields leaves
19 receipt-vector, 13 system-vector and 14 map candidates. Requiring
the same child calls as the inner Result leaves seven of each. We test
the hypothesis that the local copies used only by this Poll have no
other direct user once the four roots are removed. The scan covers
`e8` and `e9` rel32 sites in `.text`, validated by decoding from the
containing FDE. No candidate sites were discarded as ambiguous. For
each role exactly one candidate has no other direct user. It is also
the nearest compatible copy to the withheld Poll.

| Role | Selected | Different copy used by the inner Result |
|---|---|---|
| Receipt vector | `0x2dfe060` | `0x2abb810` |
| System vector | `0x2e02260` | `0x2ac26c0` |
| Map | `0x2dee7a0` | `0x2aaa230` |

This rule is an inference tested on these three compiler-local copies.
It gives no guarantee about indirect users or arbitrary link layouts.
After revealing the Poll the verifier checks its tag 4 test, BlockBody
at +816, vectors at +888 and +912, map at +936 and receipt stride 40.

## Version evidence, unwind and controls

All eight anonymous literals agree exactly with the compiler. All eight
Rust Locations agree in path suffix, line and column. Seven reference
`state.rs`, one `core.rs`. Three lines in `state.rs` retain their positions
in 1.52.3. The other four move from 387, 471, 472 and 502 in 1.53.1 to
392, 476, 477 and 507. The `core.rs` statement moves from 584 to 562.
The older-version check compares identical source lines, with the
[earlier dual-build experiment](../RE-009-i3910-a-point-versions/README.md)
providing independent context. The absolute source prefixes differ. These
observations favor 1.53.1 among the two versions. They cannot establish
the exact version, and cancellation alone cannot distinguish them.

[frames.py](frames.py) uses the compiler CIE and independently identified
Rust personality. For each PC the two adjacent records of that CIE leave
one FDE and one aligned LSDA gap of the predicted sizes. All four complete
FDEs and all four raw LSDAs agree, including the null catch entries.
No additional unwind or data ownership is proposed.

[comparison.json](comparison.json) includes raw byte differences for the
prior candidates, the zero-mask comparisons, decoded instructions, call
sites, and 234 rejected alternate links. Flipping one bit at each of the
3,025 code positions and at eight frame or LSDA positions fails. With
a String result and a large capture, the cancellation probe is also
547 bytes but its tag at +201 is 1 instead of 3. Its placed comparison
fails at that byte. Without the leading Option the cancellation is
553 bytes. Two-unit and changed-inlining full-worker probes also miss.
The sizing model's Stage is 200 bytes versus the independently matched
236. The same-unit BlockBody is 430 bytes versus the independent 429.
Those helpers are outside the four claims. This evidence establishes
individual compiler windows with disjoint link choices. The original
whole Rust type graph, complete task build, database behavior, whole-ELF
identity and all full-scope acceptance gates remain separate.
