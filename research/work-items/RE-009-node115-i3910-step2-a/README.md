# RE-009 · #3910 · Dropping the archive point result during poll cleanup

Component `storage`, Linux x86-64 node #115 only.
`artifacts/node/115/hl-node` SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Original base `636f5ad4768ce4760ec783a4c3c56e9799c9eb8f`.
Offline replay at `f3a22efe1cad1572e33636ffed702d9aac77f43c`.
All intervals are half-open ELF virtual addresses.

## Evidence

Change types: non-ui

Proof of change: One new complete Rust core destructor candidate at
`0x2a978d0..0x2a97be8`. [Task ownership](../RE-009-node115-archive-task-ownership/)
reported 773 bytes and [point output](../RE-009-i3910-point-output/) reported
58 against 792. [Archive cleanup](../RE-009-i3910-archive-cleanup/) matched
several children and left this parent open. The new build emits 792 bytes
and agrees at all 792 after 24 independently predicted placements.

Test results: [Offline log](offline.log) covers two fresh serial builds,
the synthetic Rust tests and the live overlap audit. The coordinator owns
repository checks. No captured binary ran. No hosted PR query or submission.

Runtime logs: [Records](records.json) include the compiler and target bytes,
exact symbols, all differing offsets, computed destinations, helper templates,
alternative matches, frame records and exception tables. [Candidate](candidate.json)
uses [placed.bin](placed.bin), produced from the object by signed field
arithmetic. For integration pin both records.json and placed.bin by their
manifest digests. No registry changes here.

The seed catalogue is empty. The [point poll](../RE-009-i3910-point-task/)
already covers `0x2b2be60..0x2b2c4f1` outside relocation fields and TLS
relaxations. The inline registry and all 1,266 listed shards showed just
that row across the two queried intervals. Prior [pair A](../RE-009-node115-i3910-pair-a/)
studied a restore writer and [pair B](../RE-009-node115-i3910-pair-b/)
studied snapshot cleanup. The latter supplies the ELF reader, dynamic
checks, metadata comparator and short LSDA decoder used here.

## What the poll releases

The prior poll object's PLT32 at +0x509 names the drop of
`Result<EvmArchiveBlock<…>, ReaderError>`. At `0x2b2c368` the target's
`e8 63 b5 f6 ff` reaches this function. A jump from the point Stage
at `0x2ab3cf2` and a call from output delivery at `0x2b16ff1` agree.
The poll LSDA at `0x263fbc` distinguishes these paths.

| Call | Pad | Observation |
| --- | --- | --- |
| 0x2b2c078 | 0x2b2c37e | Point lookup unwind takes the reader cleanup path |
| 0x2b2c1a7 | 0x2b2c348 | Stage release unwind stores tag 2, calls the task ID guard and falls through to 0x2b2c360 on return |
| 0x2b2c1d9 | 0x2b2c311 | TLS destructor registration unwind jumps to 0x2b2c360 |
| 0x2b2c368 | 0x2b2c372 | Result drop uses rsp+0x90 and has a panic-in-cleanup pad |

These are conditional transfers. The table does not show whether any
particular call throws. In records.json the selected poll rows contain
call VA, encoding, covered start, end, pad and action. The new destructor's
own 14 call-site rows use offsets from its entry.

The first dword equals 2 on the error path. The word at +8 selects
no drop below 2, indirect disposal via the first slot at 2, and string
storage release for the remaining valid tags when capacity is nonzero.
The success path calls the header payload's vtable at +32 with the
address of row+0x58. It drops the body, loops over 40-byte receipts,
calls the element drop for the system vector and frees capacity times
288. The final map uses the minimum signed word for its tree representation
and splits the other representation into two slices of 56-byte pairs.
The unwind from the first slice at +0x1c7 reaches +0x216 and releases
the second at +0x21f. The receipt loop call at +0x8d reaches +0x2a5
on unwind and the remaining receipts still run before field cleanup.

## Reconstruction and placement

[build.py](build.py) composes [point.rs](point.rs) with the actual
`ReaderError` declaration from `src/node115-db/archive-block/async_reader.rs`,
the MIT [row model](../RE-011-evm-archive-row-drop-230e6e0/roots.rs),
[transaction model](../RE-011-evm-tx-collect-1768fe0/transactions.rs)
and [block model](../RE-011-node115-evm-block-node-176cc20/harness/hlevm/src/lib.rs).
Both vectors use ordinary Vec. A leading Option<u64> and six words
replace eight opaque header words to supply the observed 0/1 niche.
The [allocator shim](../RE-009-i3910-storage-snapshot-drops-wave2/jem_shim.rs)
uses the x86-64 max alignment 16 from tikv-jemallocator 0.6.0 for
zero flags. Its implementation uses libc. These are local layout and
call-boundary hypotheses. No production source was edited.

An exploratory 799-byte build outlined receipt iteration and inlined
the system loop. Retaining additional users of Vec<TransactionWire>,
Vec<Option<Receipt>> and the receipt slice, with LLVM inline threshold
260, gives the observed boundaries. With the shorter crate name `point`
the same code had a [124-byte final FDE](rejected-frame.json), including
four extra terminal zeros. The `point_result` build moves that entry
within the object and gives 120 bytes without trimming. Crate name and
threshold are probe choices.

| Section | VA | Equal raw | Equal after placement |
| --- | --- | ---: | ---: |
| Rust drop glue | 0x2a978d0 | 703/792 | 792/792 |
| LSDA | 0x256938 | 92/92 | 92/92 |
| FDE | 0x1170ffc | 109/120 | 120/120 |
| Shared CIE | 0x103d604 | 28/32 | 32/32 |

The frame index row is at 0xbe4594. All 696 code bytes outside 14
PLT32 and 10 GOTPCREL fields agree. Each four-byte field is
destination minus four minus field VA. No final masks. The eight
direct Rust helpers are independently compiled in the same build.
The verifier compares each helper outside its own RELAs against every
disjoint indexed FDE of that size. It selects the nearest matching
start by absolute distance, with the receipt exception below.

| Rebuilt helper | Selected VA | Matching extents |
| --- | --- | ---: |
| Block body | 0x2aa5160 | 15 |
| Receipt | 0x2310540 | 23 |
| System vector elements | 0x2327e80 | 1 |
| Tree iterator | 0x24812e0 | 3 |
| Ring slice | 0x24af750 | 3 |
| Receipt vector | 0x2abb810 | 19 |
| Whole system vector | 0x2ac26c0 | 13 |
| Whole map | 0x2aaa230 | 14 |

The unique 173-byte system vector match calls the compiler's same
Receipt symbol twice, predicting 0x2310540. Nearest alone would pick
0x29f11c0 and fails both calls. All nine cross-helper references agree.
The runtime bindings use checked ELF RELATIVE slots 0x64df4a0 and
0x64df4c0 for sized deallocation and cleanup panic, plus the
_Unwind_Resume PLT at 0x63f0a50. The frame uses the observed CIE,
function and LSDA addresses and personality slot 0x64efa28.
The text prediction uses no displacement from its own target interval.

## Replay and limits

From the repository root with Linux x86-64, Python 3.14.10, Capstone 5.0.7
and rustc 1.95.0 (59807616e, LLVM 22.1.2), run

```sh
p=research/work-items/RE-009-node115-i3910-step2-a
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -u "$p/replay.py" --audit
```

The optional audit prints current overlaps separately, so registration
can change without invalidating the historical comparison. The default
replay checks pinned inputs and the saved output. `--record` regenerates
the three measurement files. Builds use rustc directly with vendored
anyhow 1.0.86 and once_cell 1.21.4, one CPU, checked overflow, opt-level 3,
16 final codegen units, ThinLTO and one linker thread. Temporary directories
under `work/i3910-step2-a` are removed between builds.

[Cases](cases.rs) use the ordinary system allocator in a separate test
build. Seven error cases include an observable anyhow cause and empty
and allocated strings. Two empty and 20 populated cases cover tree
and wrapped deque ownership, with one injected panic at each of nine
payload positions for each representation. These check release order
and exactly-once callbacks. The byte comparator rejects all 696 fixed
byte flips, each omitted RELA, each shifted destination, every placed
byte flip, truncated and shifted extents and a shifted LSDA.

Only one rust-core candidate, zero first-party bytes, zero repeat
credit for helpers, callers or metadata. Original types, exact compiler
context, linker layout, transitive helper placement, dynamic callbacks,
the actual allocator and complete storage identity remain open. No
gate change. Next check whether the receipt and map helpers' own
remaining operands can be predicted without their target fields.
