# RE-009 #3910 · Place the Locus parallel checkpoint path

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and registry base `d4566b0aaf3c228b9e6c77965a486df9ebc61e9d`.
The eight [prior registrations](previous.json) retain their original ownership,
IDs, extents and full candidate history. Storage reaches these functions
through the Locus group of the ABCI checkpoint. The five Rayon registrations
belong to Foundation / vendored-crates. The three drop registrations retain
ABCI / rust-core. No new ranges or milestone changes.

## Results

The [unmasked comparison](comparison.json) covers 3,272 bytes of compiler
text, including all 81 relocations from fresh objects. The original unplaced
models matched 2,956 bytes. The prior registry had already placed 19 fields
on the drop path, for 3,032 raw equal bytes. This comparison places the
remaining 62 and removes 251 masked bytes, including three instruction bytes
at the TLS relaxation. Raw equality increases by 240 bytes.

| Start | Role | Extent | Previous raw | Previous fields still masked | Full compiler fields | New raw |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| `0x3ddbda0` | CallbackB | 151 | 140 | 3 | 3 | 151 |
| `0x3ebe3f0` | bridge | 575 | 536 | 10 | 10 | 575 |
| `0x457ccb0` | consume_iter | 438 | 430 | 2 | 2 | 438 |
| `0x3b91fe0` | in_worker | 164 | 134 | 7 | 7 | 164 |
| `0x3b8ab50` | inner join | 964 | 861 | 27 | 27 | 964 |
| `0x41c70d0` | entry slot drop | 316 | 306 | 3 | 9 | 316 |
| `0x3d95590` | recursive slot drop | 316 | 305 | 3 | 9 | 316 |
| `0x41d4490` | buffered writer drop | 348 | 320 | 7 | 14 | 348 |
| Total | | 3,272 | 3,032 | 62 | 81 | 3,272 |

The eight compiler CFAs, ranges, CIEs, personality records and exception data
agree without trimming. At the observed metadata addresses, recomputing
CIE, text and LSDA distances reproduces 672 FDE bytes, 56 bytes across two
shared CIEs and 213 LSDA bytes from five functions. These address anchors
test the records. They receive no separate data credit.

## Compiler inputs

[build.sh](build.sh) used one low-priority CPU on an existing Boat Linux
x86-64 machine. The [first](build.log) and [repeat](repeat.log) runs use
Rust 1.95.0, LLVM 22.1.2, checked overflow and the published offline lockfiles.
The input bundle contained the [source list](BUILD.sha256) and scripts.
No node data or previous comparison files were staged. [capture.py](capture.py)
reads whole STT_FUNC sections, relocations, symbol aliases, frame programs and
exception tables. Both builds produced identical [object records](objects.json).
Neither a captured program nor the generated probes were run.

* The [typed Locus source](../RE-009-node115-abci-locus-parallel/) uses vendored
  Rayon 1.10.0 and rayon-core 1.12.1, the existing root interfaces, a modeled
  buffered sink, and 16- and 59-item callers. One CGU at the original inline
  threshold emits the 1,314-byte materializing caller. A separate 16-CGU
  ThinLTO profile emits the 151-byte callback, 575-byte bridge and 438-byte
  worker. The unplaced bodies and relocation shapes of those three match the
  second probe below. Its scheduler and slot drop differ at 174 and 366 bytes.
* The [worker probe](../RE-002-rayon-locus-worker/) with 14 CGUs retains an
  addressable child destructor and a 16-item group zip. Seven full sections
  including the scheduler, join and both child drops come from this one
  compilation. Every named edge in `prediction.json` is checked in that
  object graph. The two 160-byte StackJob drops have identical symbol
  spelling in distinct objects. Each join has a copy in its own object.
  With 13 CGUs the equal-length bridge has 107 fixed differences.
  `--emit=obj` alone changes code generation and yields a 542-byte bridge.
  The records retain both kinds of failure. The locked allocator dependency
  uses the prefixed configuration for compilation only and the linker is
  disabled. The model's 568-byte writer fails the target extent.
* The separate [leaf probe](../RE-009-i3923-abci-root-leaf-drop/) with two
  CGUs reconstructs the 348-byte writer and a 209-byte error destructor.
  The alternative direct error-drop address yields a 350-byte writer.
  The successful model represents update by an external Rust function.
  This comparison tests the call boundary and keeps the implementation
  of the update outside scope.

These are multiple independently compiled contexts. Exact matches here
do not identify the producer's partitioning or establish a full node link.

## Disjoint placement

The original work items document candidate addresses, some observed call
destinations and several prior failures. This is a reconstruction with
known roles and starts. The [predictor](predict.py) consumes the new compiler
objects and the pinned ELF through the existing
[exterior reader](../RE-009-i3910-props-link/image.py). Before inspecting
external code it overwrites all eight text and FDE spans through the next
indexed start. The parent `0x3d2a000` and unrelated `0x2957750` join are
also absent. Prediction discards the exception tables and checks guarded
reads at the two ends of every withheld interval. Both zero and `0xcc` fills
produce the same [prediction](prediction.json) and [text](placed.bin).
The hashes in [prediction.log](prediction.log) were recorded before direct
byte comparison. Historical operand tables and registry bodies are replayed
after placement.

The following relationships determine the fields under the stated local
sharing and liveness assumptions. Offsets are displacement offsets in bytes.

### Jobs and joins

The 983-byte exterior join, 302-byte inline job and 549-byte queued job have
two matching sets under the corresponding compiler fields. The three calls
at +499, +100 and +118 converge on one bridge per set. For each cold and
cross-worker routine the address of its StackJob selects the job that calls
that same exterior join. The 164-byte scheduler references the 964-byte
inner join. This separation explains why the exterior edges survive when
both scheduler and inner join are hidden.

| Exterior role | Locus | Other stream |
| --- | --- | --- |
| Outer join | `0x35cce20` | `0x544b8c0` |
| Inline job | `0x35c63f0` | `0x54477a0` |
| Queued job | `0x3720eb0` | `0x566cc50` |
| Cold routine → job | `0x3f11110 → 0x3717530` | `0x4f08fb0 → 0x5667b70` |
| Cross routine → job | `0x3b8d4d0 → 0x371a940` | `0x59e7640 → 0x565f110` |
| Bridge | `0x3ebe3f0` | `0x5b37320` |

The other stream's 964-byte and 983-byte join operands agree in 25 of 27
positions. The differences are the location of a sleep counter assertion
and the cleanup copy. The corresponding 25 exterior Locus operands supply
the inner join's deque, job, bridge, runtime, panic, TLS and unwind roles.
The three disjoint 215-byte scheduler and 1,273-byte join pairs entering
`0x3ebe630`, `0x3ebe950` and `0x3ec15a0` agree on sleep counter Location
`0x6474538` and worker key `0x6474550`. This 24-byte separation also holds in
the opposite stream. The model assumes these local copies are shared.

Five 160-byte cleanups match the compiler shape. Two lack a visible caller
after redaction. Only `0x3cee7b0` lies in the Locus interval from inline job
to bridge. Both opposite-stream cleanups and the Locus outer cleanup satisfy
the same region rule. Assigning the remaining copy to the inner join assumes
locality and surviving uses of retained objects. Without the region rule the
missing incoming edge alone is ambiguous.

### Callback, bridge and TLS

The opposite stream's 137-byte callback and 715-byte bridge both select
the 17-byte worker accessor `0x5bbd780` and global registry slot `0x64e4e70`.
The accessor reads the FS base and forms the worker address at −0x488.
Three neighboring schedulers and the opposite scheduler agree. The
GOTTPOFF instruction changes from a RIP-relative MOV to an immediate MOV
preserving its register. Two TPOFF32 operands use the matching exterior
join's panic offsets −1120 and −1112. Nothing reads runtime TLS.

The shared split panic message is `mid > len`. Five other local calls each
for Rayon slice/mod.rs (984, 40) and vec.rs (221, 35) bind the distinct
literal copies `0x7a160f` and `0x7d3c9f` and their Locations `0x646f068` and
`0x648f4f8`. The alternatives include four copies of each Location.
The predictor assumes the same compiler paths share the bindings of the
surrounding bridge group. All 78 non-TLS fields use `S + A − P` with addend
−4, including GOT cells for indirect calls.

### Child cleanup and writer

The compiler worker selects one local child drop and both child drops
recurse to the other copy. There are 257 exterior references to
`0x41c70d0` and none to `0x3d95590` after redaction. The two-child and
five-child serial groups alone contribute seven references to the former.
The placement assumes the ordinary surface uses the entry copy.
The two outside 316-byte peers supply deallocation and unwind roles.
The exterior 348-byte writer `0x23378b0` and adjacent 482-byte buffered
routine `0x2337a10` agree on the error and WriteZero copies. In the Locus
cluster the 482-byte sibling `0x41d42a0` instead selects `0x41c6ff0` and
`0x64820e0` twice each, with the same remaining shared imports and source
locations. The two writers therefore admit a test that distinguishes both
an identical message and a same-sized error destructor.

## Separate parent test

[caller.py](caller.py) masks all 17 parent fields, all three callback fields
and all three counterpart callback fields before a fixed-byte comparison.
The parent matches 1,246 fixed bytes in only one of eight 1,314-byte FDEs.
The Locus callback matches 139 fixed bytes in one of 105 151-byte FDEs.
The opposite callback matches 125 fixed bytes in one of 200 137-byte FDEs.
The [supplement](caller.json) also records a distinct test with all eight
whole bodies and both additional intervals erased. The direct and RIP
opcode scan, including unaligned hits, finds one reference to `0x57c3b30`
from `0x54423c0` and none to `0x3ddbda0`. Neither has a RELATIVE pointer.

The one-CGU parent at displacement +1302 and the 16-CGU parent at +1006
both name the callback symbol whose 16-CGU body has 151 bytes. The explicit
59-slot control also names this symbol. Arity therefore cannot select the
callback alone. Assigning the parent to `0x3ddbda0` assumes the retained
callback has a direct live user in this group. An unobserved indirect
reference, a different surviving caller or an unused retained specialization
would weaken that inference. No parent operand, new table or additional
helper registration is claimed here.

## Offline replay

From the repository root with the pinned ELF, Python 3, Capstone 5.0.7 and
pyelftools 0.33, run the following. The optional history check requires
the original commit locally. The frozen historical rows and original
compiler body hashes are checked with or without it.

```sh
p=research/work-items/RE-009-i3910-locusjob43
w=$(mktemp -d)
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -B "$p/predict.py"
python3 -B "$p/caller.py"
python3 -B "$p/verify.py" --history --propose "$w/replacements.json"
```

To repeat the two compiler captures on Linux x86-64, use the already installed
toolchain and locally cached locked dependencies, with the same `p` and a
fresh scratch directory. The actual comparison used two separate output
directories on the same filesystem. Compiler object hashes can depend on
source paths and crate caches.

```sh
sha256sum -c "$p/BUILD.sha256"
for tag in first second; do
    bash "$p/build.sh" "$w/$tag"
    python3 -B "$p/capture.py" "$w/$tag" "$w/$tag.json"
done
cmp "$w/first.json" "$w/second.json"
cmp "$w/first.json" "$p/objects.json"
```

[Controls](controls.json) include 31 incorrect placements that still pass
the old masks, 14 mutations of disjoint exterior references and nine failed
compiler profiles. All 2,592 possible single-bit operand changes, one
bit change per text byte and one per distinct compared metadata byte fail
the full comparison. [Offline log](offline.log) records the checks. Remaining
questions include the full build layout, predicate and writer identities,
runtime scheduler behavior, indirect targets and complete checkpoint outputs.

