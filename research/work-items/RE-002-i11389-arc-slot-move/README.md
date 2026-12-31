# RE-002 · #11389 · What changes the 24-byte queue move at 0x581aab0?

Component `foundation`, dependency `vendored-crates`. Linux x86-64 node #115
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The base is `8742f214addb06b45757c9972bd800227e156e3f`. Addresses are ELF VAs.

## Finding

The [earlier probe](../RE-002-node115-p06-tokio-push-arc-string/README.md)
leaves 12 fixed differences in the complete FDE `0x581aab0..0x581aca9`.
The series here changes only how the probe transfers a value into a reserved
empty slot. One variant recovers the observed instruction order. This is a
source hypothesis. The original Tokio implementation still differs.

| Source | LLVM operation on the 24-byte argument | Raw equal / 505 | Fixed equal / 477 |
| --- | --- | ---: | ---: |
| Vendored Tokio 1.53.1 | memmove | 472 | 465 |
| Explicit disjoint move | memcpy | 484 | 477 |
| Same split, overlap permitted | memmove | 472 | 465 |

At +0x182 the node loads the last eight bytes, stores them at +0x186 and
loads the first sixteen at +0x18b. Both controls load the first sixteen
before touching the tail. They reproduce the earlier compiler body exactly.
Both differ from the disjoint variant only at +386 through +397 decimal.
The overlap control uses the same pointer, ownership transfer and publication
as the disjoint variant. It changes only the Rust copy primitive. No assembly,
target fields or machine-code edits are used to produce the candidate.

## Source and ownership

[build.py](build.py) copies the earlier 14-layout probe and the repository's
Tokio into fresh directories. It uses the repository path dependencies, the
sync feature and [this lock](Cargo.lock). The earlier full-feature lock
requires crates missing from this offline cache. The original-source control
establishes the same 505 bytes under the smaller build. The 14 payload names
alias one body in each build. They cannot distinguish the original Rust type.

The experiment keeps the payload owned through the fallible block lookup.
It passes the address of the by-value argument to the exclusive slot writer.
The source and the reserved queue allocation are disjoint. After the copy,
the writer returns the offset, the sender forgets its moved value and the
existing Release operation publishes the slot. No second owner is dropped.
There is no fallible work between the copy and giving up ownership in this
non-Loom build. This change is confined to a temporary copy of Tokio.
Production code, vendored sources and the original negative result stay intact.

The [two delivery paths](../RE-008-i3926-link-fanout/README.md) call the
same push at 0x57e7a29 and 0x57e7dd2. The queue test uses the observed
shared string, seconds and nanoseconds shape. It checks FIFO, full and
closed refusal, pointer identity and strong counts through repeated block
transitions and dropping a nonempty receiver. Capacities are 1, 31, 32,
33, 63, 64 and 65. This is a local ownership test, not a concurrency proof.

## Static comparison

[verify.py](verify.py) checks the target digest, both callers, the exact
FDE, the compiler object and LLVM IR. All seven compiler fields are zero
with addend −4. Only those 28 bytes are excluded from the fixed comparison.
No placement is claimed. The target destinations below are observations.

| Offset | ELF form | #115 destination | Meaning |
| ---: | --- | --- | --- |
| 141 | GOTPCREL | 0x64df480 → 0x6355830 | jemalloc |
| 448 | GOTPCREL | 0x64df490 → 0x141e251 | allocation error |
| 457 | PC32 | 0x64b68e0 | block.rs line 361 column 36 |
| 463 | GOTPCREL | 0x64df520 → 0x1681da0 | addition overflow |
| 487 | GOTPCREL | 0x64e4cb8 → 0x5a8e7c0 | Arc slow drop |
| 495 | PLT32 | 0x63f0a50 → slot 0x64ee178 | _Unwind_Resume |
| 501 | GOTPCREL | 0x64df4c0 → 0x1680cab | cleanup panic |

The compiled and observed overflow paths share the Tokio file suffix,
line and column. The path prefixes differ. The unwind comparator reports
`padding`. Its 68-byte compiler CFA tail has four extra final DW_CFA_nop
bytes against 64 in #115. The CIE, personality, CFA program after this
bounded trim, exception table, types and landing pads agree. The check
rejects a mutation at every code or placeholder byte, each offset, kind,
symbol and addend, and one change each to the CIE, CFA and LSDA.

## What happens when two senders need the next block?

The earlier [link delivery](../RE-008-i3926-link-fanout/) cases had
space at the tail. [blocks.py](blocks.py) follows the push across
32-slot boundaries. It interprets #115 and this packet's unplaced object
separately, using the repository instruction model. Each virtual sender
has private registers and a stack. Only the queue heap is shared.
The synthetic allocator is the only successful call boundary supplied
to the model. The unplaced comparison uses its own zero-displacement
slot for that hook. No linked operand is copied into the object.

Offsets below are relative to 0x581aab0. The following counts apply
per instruction model over the successful runs.

| Compare-and-swap | Offset | Success | Lost |
| --- | --- | ---: | ---: |
| Link the new block | +0xbf | 45 | 28 |
| Link after the winner | +0xe2 | 7 | 21 |
| Retry farther down the chain | +0x106 | 21 | 35 |
| Advance the shared tail | +0x139 | 213 | 28 |

A lost link leaves the new allocation with the sender. The sender
changes its start index and tries farther down the chain. It returns
to the first winning successor to store the message. With four
reservations from 32 through 35, publications are 35, 34, 33, 32.
All four allocations remain reachable. The next 124 posts consume
the rest of those four blocks without another allocation.

A separate 672-state matrix covers distances 0 through 5 and every
offset. At each distance the predecessors are either all full or one
has slot 15 outstanding, at every possible position. Tail advancement
requires distance greater than offset. It stops at the first incomplete
block. These are synthetic starting states. They need not occur under
every workload.

The tail position read at +0x14a supplies the number stored at +0x14e
before the release bit at +0x160. Reserving ticket 33 just before this
read records 34. Reserving just after records 33. The model also checks
the initialized links, live blocks, payload writes and publication mask.
For a null allocator result it checks an 8-byte alignment and 800-byte
size at +0x1be. The ticket is reserved but no slot is published.
The replay stops before the allocation-error handler. No assertion
about an abort, unwind or recovery follows.

### Independent channel check

[observe.py](observe.py) instruments disposable copies of Tokio 1.53.1.
[The observer](observer.rs) runs nested senders at five selected
boundaries on one thread. It logs a new link attempt (A followed by
the origin block start), release (R followed by block start and observed
tail position) and publication (P followed by ticket). Publication
logging precedes the ready-bit update. No pause is inserted between
the two. The observer does not inspect published payloads.

[channels.rs](channels.rs) uses bounded channels, one through eight
senders at growth, two senders around the watermark read and two through
eight competing for the tail. For the latter, it delays ticket 31 until
all later slots of the initial chain have been published. It drains
2,631 messages per build, checking receive order, seconds and nanoseconds,
Arc pointer identity and counts, and final capacity. All three builds
and both instruction models produce [the same 17 traces](blocks.tsv).
Columns are schedule, count and ordered events. The common file has
12,488 bytes and SHA-256
`73183345a65a718912108df62b40a9097c4840bba747ce984d83a3aee556377f`.

[growth.log](growth.log) also records nine rejected changes to the
compiler body in memory. These exercise the tail predicate, allocation
size, three link indices, readiness test, release bit, write order and
publication mask. The schedules do not test arbitrary interleavings,
hardware memory ordering, concurrent receivers or a real waker. The
matrix and allocation refusal are interpreter-only checks. No additional
code window, slot placement or gate is claimed.

## Reproduce

From the repository root on Linux with Rust 1.95.0, Python 3.12, a C
toolchain and the read-only #115 image. Each invocation needs a new output
directory with space for three separate locked Cargo builds. The Rust tests
use [ownership.rs](ownership.rs) and the separate local channel
observer. The node image is opened for data comparison only.

```sh
p=research/work-items/RE-002-i11389-arc-slot-move
sha256sum -c "$p/MANIFEST.sha256"
out=$(mktemp -d)
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=3
unshare -Urn python3 -B "$p/build.py" "$out"
unshare -Urn python3 -B "$p/verify.py" "$out"
unshare -Urn python3 -B "$p/observe.py"
unshare -Urn python3 -B "$p/blocks.py"
python3 -B -m unittest discover -s tests -p test_arc_slot_growth_115.py
```

See [offline.log](offline.log) for two runs and [comparison.tsv](comparison.tsv)
for denominators. [candidate.bin](candidate.bin) contains only the unplaced
compiler body from the first run. No registration, identity or gate change.
The original crate graph, exact payload type, linked addresses and reason
for the original ordering remain open. Can an unmodified Tokio build
produce the same lowering in a larger sender graph?
