# RE-009 · #3910 · Inclusive archive reads and a failing row destructor

Linux x86-64 node #115 only, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Original base `636f5ad4768ce4760ec783a4c3c56e9799c9eb8f`.
MIT. All addresses below are ELF VAs before load bias, with exclusive ends.

When a worker returns the wrong number of rows and dropping one row
unwinds, which rows remain owned by the poll? Can one Rust compilation
also reproduce its diagnostic, nested destructors and unwind routing?

## Evidence

- Change types: non-ui
- Proof of change: [Compiler and comparison records](records.json) give
  2,254/2,254 placed code bytes and 520/520 data bytes, zero masks.
  The five existing code comparisons gain 215 agreeing positions. There
  are zero new functions and no registry or acceptance edits.
- Test results: Both clean serial builds produced identical 16/16 consumer
  objects, five passing Rust tests apiece and 21 matching trace cases.
  Two independent compiler controls failed their full extents as expected.
- Runtime logs: [Offline replay](offline.log) includes versions, target,
  synthetic traces, comparison counts, controls and output hashes.
  Only the new Rust tests execute. Shared checks belong to the coordinator.

### Scope and earlier work

The [#3922 range poll](../RE-011-i3922-store-range/README.md) already
owns the full 1,639 bytes in `fp-evm-rpc`. It includes both
`evm_rpc/src/evm_store.rs:465:39` and `db/src/block_reader.rs:45:114`.
The [archive joins](../RE-009-node115-archive-joins/README.md),
[join error](../RE-009-node115-archive-join-error/README.md),
[fee cancellation](../RE-011-i3922-fee-range-drop/README.md) and
[Wave 4](../RE-009-i3910-storage-relocations-wave4/README.md) covered
individual code shapes, observed destinations and partial placements.
The [point placement](../RE-011-node115-i3922-archive-placements/README.md)
includes the shared reader drop at 0x29f5570, excluded here. Earlier #3910
pair A and B covered a restore writer and snapshot drops. Step 2 A
investigates the point task result. The address seed list was empty.

[Witnesses](witnesses.json) pin the original five candidates and helper
identities. At `f3a22efe1cad1572e33636ffed702d9aac77f43c`, checking the
root and 1,266 code shards still found those five candidates. The root
and 360 data shards had no overlaps with the nine data spans. The
intervening #3922 registrations changed the evidence for 0x2a191e0
and 0x29f5570, preserving their target hashes. Replay reads pinned
historical source excerpts and ignores subsequent registry changes.

### Complete code comparisons

| VA interval | Allocation | Object equal | Prior equal | Placed equal | RELA |
|---|---|---:|---:|---:|---:|
| 0x2a0acc0..0x2a0b327 | EVM RPC inclusive poll | 1,466 | 1,466 | 1,639 | 44 |
| 0x29e7380..0x29e746b | Storage, Rust core reader future drop | 207 | 227 | 235 | 7 |
| 0x29ec150..0x29ec1af | Storage, Rust core worker future drop | 87 | 91 | 95 | 2 |
| 0x29b0880..0x29b0963 | Storage join failure | 190 | 209 | 227 | 10 |
| 0x2a02770..0x2a027aa | Foundation, vendored format helper | 46 | 46 | 58 | 3 |
| Total | Five existing functions | 1,996 | 2,039 | 2,254 | 66 |

Zero of five equal as unlinked objects. All 1,990 bytes outside the
66 four-byte compiler fields agree. The 215 additional agreeing positions
split into 173 RPC, 18 storage first-party, 12 storage Rust core and
12 foundation dependency. [Candidate rows](candidates.json) preserve
the same IDs, dependency tags and previous candidates. Only the nine
data contributions are proposals for new spans. [placed.bin](placed.bin)
concatenates the independently placed compiler sections at the listed
offsets. No target byte enters the Rust sources or compiler objects.

### Observations and interpretation

The normal worker-error call at 0x2a0b07b reaches 0x29b0880. Its call
at 0x29b08b7 passes format arguments to 0x2a02770. The latter chooses
between 110-byte and 51-byte message helpers, identified by the
compiler's two concrete anyhow message symbol sizes. Its caller has
a separate cleanup at 0x29b0945 if formatting unwinds. The poll's
0x2a0b21d landing path sets the worker state to 2 before 0x2a0b29d
calls 0x29ec150. Normal and exceptional reader drops at 0x2a0b0df and
0x2a0b2c2 both call 0x29e7380.

On success, 0x2a0b0ec compares length against the saved inclusive count
at +0xe0. Equality transfers the vector with tag 0x28. A mismatch enters
0x2a0b10b. The normal loop increments the length once, then computes the
next row address and decrements the count **before** calling 0x230e6e0
at 0x2a0b120. That call's LSDA entry selects 0x2a0b2db. The cleanup
decrements the retained count first and stops at zero. It starts at the
already advanced pointer, so the failed row is never retried. For five
rows with a panic on zero-based row 2, calls are 0, 1, 2 normally and
3, 4 while unwinding. Both loops use stride 992. Both release capacity
times 992 bytes for nonzero capacity. The exceptional path writes 2
to outer state +0xf0 before resuming. A second failure at 0x2a0b2ef
routes through action 1 to 0x2a0b321 and the panic-in-cleanup slot.

[paths.py](paths.py) checks the instructions, call-site ranges, landing
pads, branch operands and allocation scale against the authenticated ELF.
It compares the loop recurrence to [Rust observations](tests.rs) for
lengths 0, 1, 2, 5, 6 and 7 with six requested, capacity two above
length and every possible single drop failure for mismatches. N and U
record the thread's panic state on destructor entry. On an exact read
the test inspects an empty log before dropping the transferred vector
itself. The tests also check repoll after panic, both pending and detached
workers with one occupied blocking thread, label formatting, reference
counts, reversed bounds, inclusive overflow and the final u64 height.
An initial test expected the panic text alone. The inherited worker
uses assert_ne!, which adds assertion details. The final check requires
the exact operation prefix, Tokio panic phrase and worker message.

### Placement and controls

[compare.py](compare.py) uses the pinned point probe's ELF, FDE and LSDA
readers. It checks entire STT_FUNC sections, FDE lengths and decoded
operands. The 15 PC32, 19 PLT32 and 32 GOTPCREL fields use S + A − P.
A is −4 except for 12 and 28 on the later table references. Direct
bindings use compiler symbol identity inside this build and historical
role hypotheses outside it. Imported memcpy and _Unwind_Resume follow
the dynamic symbol and PLT records. Local GOT targets require unique
RELATIVE slots. Absolute string pointers are paired with the dynamic
addends and checked against literal and descriptor contents.

The disjoint point poll picks among four equal copies of each lu.rs
location. The LEA at 0x2a90e3d selects one of 38 identical colon formats.
The next poll dispatch at 0x2a0b35d predicts the end of the three
four-entry switch tables. Each arm is a compiler PC32 reference to an
instruction boundary. FDE addresses come from .eh_frame_hdr. Neighboring
FDEs supply the CIE and extent, and the next LSDA minus the compiler
section size predicts each LSDA start. Adjacency is a layout hypothesis.

| Owner | Table VA and size | FDE VA and size | LSDA VA and size |
|---|---|---|---|
| 0x2a0acc0 | 0x601254 + 48 | 0x11694c8 + 84 | 0x24eafc + 124 |
| 0x29e7380 | | 0x1164a34 + 72 | 0x24c42c + 24 |
| 0x29ec150 | | 0xd76f04 + 40 | |
| 0x29b0880 | | 0x1161288 + 56 | 0x248b70 + 36 |
| 0x2a02770 | | 0xd78c84 + 36 | |

Data agree at 426/520 positions before placement. All 184 LSDA bytes
agree directly. Each placement repeats with all 14 spans withheld
from the placer using zero and 0xcc. Corruption checks reject low-bit
changes to each of 2,774 compiler and target positions, 91 omissions
and 91 shifts including the five CIE backlinks, 59 alternate bindings
and both length changes per span.

## Replay

From the repository root on Linux x86-64 with the installed tool versions
in [offline.log](offline.log), run

```sh
p=research/work-items/RE-009-node115-i3910-step2-b
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/replay.py"
```

[compose.py](compose.py) combines the existing range and join-error Rust,
the [external handle](../RE-011-node115-i3922-step2-a/owned.rs) and an
[allocator ABI probe](../RE-009-node115-abci-line-count-watch/probe/alloc.rs).
[inputs.json](inputs.json) pins source inputs and the range harness lock.
[build.sh](build.sh) invokes rustc 1.95.0 directly with vendored Tokio
1.53.1 rt, pin-project-lite 0.2.19 and anyhow 1.0.86. One CPU, -O, checked
overflow, 16 consumer codegen units, ThinLTO, tail duplication size 3,
tail merge size 2, remapped paths and a no-op linker retain the post-LTO
objects. [test.sh](test.sh) builds only the instrumented system-allocator
tests for execution. Scratch stays under `work/i3910-step2-b/`.

The literal diagnostic caller prevents specialization to a single format.
Removing it yields 220 vs 227 bytes and nine vs ten fields. Renaming the
second driver to `suspended` moves it after the poll. With the original
name the terminal poll FDE is 88 vs 84 bytes. Neither control receives
partial extent credit. Exploratory four-unit builds also missed the poll
and diagnostic at 1,669 and 196 bytes.

## Limits

Placement assumes observed layout and historical helper roles. The exact
private types, compiler flags, full row destructor, database payload,
allocator, dispatch vtable, CIE identity and other helper bodies remain
open. The query returns synthetic rows. The single-panic traces test the
Rust probe, while secondary panic routing and deallocation size are static
observations only. No captured program, database or network ran. No
whole-component or gate claim. Next test whether the range task's actual
scan result can replace the synthetic query without changing this poll.
