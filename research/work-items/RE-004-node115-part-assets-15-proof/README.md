# RE-004 #3908 side-two spot queue growth on Linux x86-64 #115

Target artifacts/node/115/hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base b7afab26968638c5f50e58fd5f8796fe725a398a plus the submitted changes.
Component assets, worker part-assets-15.

## Scope

In src/node115-spot-scalar-conversions, src/lib.rs covers scalar rounding,
metadata and side-two dispatch including the scheduling queue. src/indexed.rs
projects indexed lookup and batch submission and directly includes
src/node115-u64-key-hash/lib.rs via path. There are no Cargo package dependencies.
The new QueueStorage::grow in src/lib.rs uses std::alloc::Layout and opaque
buffer words. tests/queue_growth.rs exercises the error boundary and reuse.
The prior RE-004-node115-spot-quantity-heap-replay stubbed 0x43bd550 to succeed.
This comparison follows that helper and the shared error split. The separate
enqueue_side_two ordering model still assumes allocation succeeds.

## Observations

offline.log records actual .eh_frame ranges, Capstone disassembly and ELF
relative relocations. The verifier checks direct branch destinations within
push, grow, finish and the error dispatcher. At 0x2d31517 the caller calls
0x24b96e0. Equal length and capacity reach 0x24b9700 via slot 0x64e5c18.
0x43bbc60 selects at least four rows or twice the old capacity and passes
alignment 8 and stride 40 to 0x43bd550. Its unsigned product overflow flag
and unsigned comparison against 2^63 minus alignment feed the rejection branch.
On valid original layouts the doubled byte count first exceeds this bound at
old capacity 115292150460684698. No allocation call occurs there.

A zero old capacity routes to 0x6355830 with the byte count. A nonzero one
routes to 0x635a7a0 with the old buffer and byte count. A zero return writes
alignment and size into the error result. The grow helper branches before
publishing either owner word. Through slot 0x64df498, 0x141e264 uses zero RDI
to select 0x141e280 for size rejection, or nonzero RDI to select 0x141e251
with (8, bytes) on null. The unused size word on rejection is ignored.
The comparator encodes absent arguments as zero.

## Inferences and limits

Allocation, reallocation and stop names are interpretations of these calls.
The verifier interprets ELF bytes as data with tools/x86_115.py. It substitutes
the two allocator returns and stops at the two error destinations. Null-mode
cases start at push. Success-mode cases start at grow and end before row writes.
Large counts use symbolic buffers. No actual allocation, row copying, downstream
panic behavior, invalid original layouts or captured execution is claimed.
Rust uses five u64s for size and alignment only. Its checked doubling assumes
a valid original layout. The target LEA itself wraps for arbitrary corrupt words.

All nine supplied leads lacked exact registered starts in the base catalogue.
The growth and finish helpers already have foundation records. No new registerable
identity or gate is claimed. The independent BinaryHeap probe in negative.rs
produced 437 bytes (probe.log) against the 446-byte push FDE. Length alone
rules out full identity for this build. No masks or relocated matches.

## Evidence

Change types: non-ui

Test results: Boat Linux AMD64, rustc 1.95.0. make doctor and make verify passed
on base. Doctor reports incomplete exact rebuild evidence. All 22 crate tests
passed, including the existing 2048 queue vectors. The integration reviewer
handles the repository-wide suite.

Proof of change: 20 optimized Rust comparisons across ten capacities and two
allocator settings match request arguments, stop payload and final owner words.
The interpreter verifies unchanged length. Changing the immediate at 0x43bbc8e
from 40 to 39 in memory sends the first rejected capacity to reallocation.
The same Rust comparator rejects that corrupted transcript.

Runtime logs: offline.log, cargo.log and probe.log. Reproduce from repository root.

```sh
p=research/work-items/RE-004-node115-part-assets-15-proof
mkdir -p work/a15
make doctor
make verify
cargo +1.95.0 test -j2 --locked --offline --manifest-path src/node115-spot-scalar-conversions/Cargo.toml
rustc +1.95.0 --crate-type lib --emit=obj -O "$p/negative.rs" -o work/a15/probe.o
nm -S work/a15/probe.o | grep ' T insert' | cmp - "$p/probe.log"
python3 -B "$p/verify.py" >work/a15/replay
cmp work/a15/replay "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
