# RE-008 #3928: staking link-ring growth preserves row ownership

Component: staking. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base: `1b6593ad92c232b0ce843f407e6f6ab1512bde58`.
Static-only observations and independent MIT Rust model; no target execution.

## Bounded question and overlap

The prior ring-insert packet left growth `0x455f010` unresolved. This packet
closes its successful row-relocation contract and immediate capacity helper,
including physical spare bytes, tie policy and header commit order. It does not
repeat spare-capacity insertion or claim recovery of allocator internals.

Fetched main before commit to `c3576bc3a`; inspected its paths and searched
the exact helper addresses. The
second-write-exits packet already records their FDEs/call closure and exceptional
exits; it does not prove wrapped-row relocation. The nonce-text-provider packet
covers shared adapter `0x43bd550` in a different specialization. Its allocator
closure is prior work, not newly credited here. No newer proof of this 41-byte
row growth contract was found. Catalogue seed-candidates.json has no inferred
seeds; this work uses actual FDEs, not comments or inventory/literal inference.

## Binary observations

Coordinates are ELF VAs, ends exclusive. observations.json pins file offsets,
body SHA-256, three direct branch edges and four relocation slots.
disassembly.txt retains the complete two small FDEs (264 bytes), one selected
incoming xref and bounded arithmetic/result windows from the shared adapter.
All selected bodies decode completely; no broad all-callers census is claimed.

| Role | FDE | Contract observed |
| --- | --- | --- |
| Ring growth | `0x455f010..0x455f0b4` | rdi points to capacity/data/head/length words |
| Capacity helper | `0x43bc7c0..0x43bc824` | grows capacity and returns with data then capacity committed |
| Shared adapter, dependency | `0x43bd550..0x43bd639` | selected product bound and result writes only |

The insertion xref `0x4546169` resolves through `0x64eabb0` to growth when
length equals capacity, then reloads those words. Growth saves old capacity C
before calling slot `0x64e64e8 -> 0x43bc7c0`. The capacity helper selects
`N=max(4,2*C)` at `0x43bc7cd..0x43bc7db` and calls `0x43bd550` with old
capacity/pointer, new capacity, alignment 1, and element width 41. The adapter's
unsigned product and overflow flag test bound 41*N by `2^63-1` for alignment 1.
A result tag of 1 at `0x43bc7fa` branches to slot `0x64df498 -> 0x141e264`;
that path precedes writes to the ring header. Normal return stores data at +8
then capacity at +0 (`0x43bc805`, `0x43bc809`). Head and length are untouched
by this helper. Allocator preservation of old bytes remains an explicit premise.

After return, growth loads H=head, L=length. At `0x455f02f`, H<=C-L returns
without row copying. Otherwise A=C-H is the high-address span and B=L-A the
low-address span. `0x455f043` and `0x455f050` choose the high span if
`A<=B || N-C<B`. High-span movement calls `memmove` through `0x64df568`:
source=data+41*H, destination=data+41*(N-A), bytes=41*A. Only after this call
returns does `0x455f088` commit head=N-A. The other branch tail-jumps to
`memcpy` through `0x64df508`, copying B rows from data to data+41*C; head is
unchanged. Both leave length unchanged. No destructor runs, and old source
bytes are not cleared: they become spare storage, not duplicate live rows.

## Inference and assumptions

For a valid ring C>=L, H<C (or C=L=H=0), its old allocation fits the signed
size bound, the allocator succeeds and preserves old bytes, and imported copies
obey their ordinary contracts. In this domain doubling does not wrap usize.
For the observed N policy, N-C>=C>=B, so the insufficient-extra-space predicate
is unreachable. Both reachable wrapped cases are fully represented:

- A<=B, including ties: move A rows upward and change head to N-A.
- A>B: move B rows above the former capacity and keep head H.

The latter uses nonoverlapping memcpy because B<=C; the former may overlap and
needs memmove. In either case logical row order and all 41 bytes per row are
preserved. For generic non-full rings the same predicate applies, though only
full rings are established at the selected staking insertion xref. Generic
header corruption, arbitrary addresses, failed allocator side effects and
asynchronous observations during header writes are outside the model.

## Independent replay and controls

From the repository root in the assigned Linux checkout:

```sh
make -j2 doctor verify > work/worker35/doctor-verify.log 2>&1
python3 -B research/work-items/RE-008-i3928-staking-ownership-ring-growth/replay.py
```

Requires Python 3, Capstone 5.0.7, NumPy and rustc 1.95.0. The replay uses the
existing digest-authenticating Image parser (hash pinned in observations.json).
Default replay reads tracked files only and creates temporary build outputs
under work/worker35. The explicit development option `--record` regenerates
observations, not used by coordinator replay. No Cargo dependencies or lockfile
are needed: probe.rs uses std and builds with `--edition=2021 -C opt-level=2`.

The independent reference snapshots logical rows, derives the final head using
span length arithmetic, and projects rows into the expanded buffer. It never
uses the model's copy sequence. It compares every physical byte, including
spare slots initialized to a fixed sentinel; that sentinel is a fixture, not a
claim that native allocation initializes bytes. Exhaustive C=0..96, every H
and L, gives **304,193 cases**: 156,753 no-copy, 74,872 high-span, 72,568
low-span, and 2,304 ties. Includes empty/full and seam equality boundaries.
Fourteen capacity cases include zero, minimum capacity, threshold adjacency
and valid old sizes whose doubled request exceeds the signed allocation bound.
No huge allocation is attempted. Overflow rejection tests the request policy,
not allocator behavior or the captured error handler.

Seven compiled incorrect variants fail assertions: wrong minimum, wrong wrap
predicate, wrong tie, 40-byte stride, stale head, truncated copy and destination
off by one. Sixty-three one-byte instruction mutations change their decoded
pin tuples with digest checks bypassed; these are static pin sensitivity, not
semantic mutation execution. A changed image is separately rejected by the
whole-image digest guard. Two Rust builds are byte-identical. offline.json
retains tool versions, exact metrics, build digest and negative diagnostics.

## Results and gaps

make doctor verify passed, including 9,666 manifests / 70,642 entries. Focused
replay passed three times with identical JSON output; no positive-check failures.
The final manifest verifier also passed 9,667 manifests / 70,648 entries
(invoked as `python3 tools/verify_packets.py --help`; this tool ignores arguments
and runs the full manifest check).
No inventory/literal inputs were interpreted or changed, so make reproduce was
not applicable. Full suite/catalogue verification remains with the coordinator.
No gate, registry, existing source or prior packet changes.

This is a successful-path semantic model plus static evidence for two complete
helper bodies, not a native ABI/body comparison or identity result. No bytes
are normalized/transplanted and no source-to-target match is claimed. Remaining
gaps are allocator implementation/failed allocation behavior, compact-to-tree
conversion, tree ownership, unlink, all callers and full identity. Next bounded
question: track ownership of the 41-byte rows through compact-to-tree conversion
without assuming the old ring may be dropped before transfer completes.
