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

## Reproduce

From the repository root on Linux with Rust 1.95.0, Python 3.12, a C
toolchain and the read-only #115 image. Each invocation needs a new output
directory with space for three separate locked Cargo builds. The only
executed Rust test is built from [ownership.rs](ownership.rs). The node
image is opened for data comparison only.

```sh
p=research/work-items/RE-002-i11389-arc-slot-move
sha256sum -c "$p/MANIFEST.sha256"
out=$(mktemp -d)
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=3
unshare -Urn python3 -B "$p/build.py" "$out"
unshare -Urn python3 -B "$p/verify.py" "$out"
```

See [offline.log](offline.log) for two runs and [comparison.tsv](comparison.tsv)
for denominators. [candidate.bin](candidate.bin) contains only the unplaced
compiler body from the first run. No registration, identity or gate change.
The original crate graph, exact payload type, linked addresses and reason
for the original ordering remain open. Can an unmodified Tokio build
produce the same lowering in a larger sender graph?
