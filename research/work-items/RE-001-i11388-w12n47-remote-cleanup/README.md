# RE-001 / #11388 / #3929: private remote cleanup at 0x2e7bfc0

Component: network transport, private Hyper fork. Worker 47, new bounded
recovery on coordinator snapshot `28db14324bba70fec04fd2692ad2adbec7958044`.
Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
New code and evidence are MIT. No shared source, registry, progress, imported
evidence or existing packet is changed. No numerical completion credit or
acceptance gate is requested. The earlier `0x2e8a280` recovery is excluded.

## New finding and ownership

The complete `.eh_frame` FDE `[0x2e7bfc0,0x2e7bff4)` contains 52 bytes.
The residual ledger labels it generic `dependency:rust-core`, and the snapshot's
root registry plus every declared shard has no overlapping comparison.
`selection.json` retains this precise ledger row, snapshot and overlap result;
it is a historical selection audit, not a dependency on a changing registry.

The two instruction-boundary-checked calls at `0x2e7d52e` and `0x2e7d54c`
pass `rsp+0x278`. The same local is the output of `0x2e7d9e0` at
`0x2e7d1d4`, with output-pointer setup at `0x2e7d1ae`. The containing
5,385-byte constructor FDE starts at `0x2e7c100`. It references the duplicate
URL diagnostic and the relocated Location `0x645a110`, identifying
`z_forks/hyper-fork/src/client/connect/http.rs:494:21`. The replay verifies
these chains directly against the authenticated target, not address proximity.

The remote constructor's stores account for a 104-byte object: string-shaped
triple at +0, timeout at +24, selected address at +40, and four iterator words
at +72. The new cleanup reads only the two allocation descriptors:

| Operation | Capacity | Allocation pointer | Size / flags |
| --- | --- | --- | --- |
| First release, if capacity nonzero | +88 | +72 | capacity times 32 / zero |
| Second release, if capacity nonzero | +0 | +8 | capacity / zero |

Both calls reference GOT slot `0x64df4a0`, whose RELATIVE addend is
`0x635de30`. The first release returns before the second is considered; the
second is a tail call. Zero-capacity cases return without calling that helper.
Iterator cursor/end and string length do not select the deallocation size.
The full FDE contains no other calls, reads of payload fields, or cold blocks.
Its real unwind rules and all instructions are retained in `observations.json`.
Addresses are ELF virtual addresses; that file also records the file offset.

**Inference:** this is the cleanup/drop glue for a private
`ConnectingTcpRemote`-shaped value. The original symbol, source declaration,
field names and exact source-level destructor remain unknown. The cleanup ABI
and ordered release behavior are established independently of those names.

## Distinction from public Hyper and limits of that comparison

The ownership proof above establishes an actual private-fork cleanup function.
The owned string and selected-address fields make this a different object
shape from the public Hyper 0.14.16 remote described in the earlier MIT
`RE-002-node115-dep-forks-hyper-fork-proof` packet: that remote carries addresses
and timeout only. `selection.json` preserves the exact relevant prior text and
its digest and source-line basis, plus the precise public archive lock record.
The two-allocation cleanup is consistent with this private extension; merely
matching generic vector cleanup would not establish this distinction.

The official public archive/source is absent from this assigned checkout.
The public-layout statement therefore relies on that prior local evidence;
this packet does **not** newly authenticate or compile upstream Hyper, establish
an exact fork base version, or prove absence of analogous functions in every
public Hyper release. A fresh full public-versus-private rebuild comparison
remains open. No networking or external source cache was used.

## Independent Rust comparison

`cleanup.rs` independently expresses the observed allocation-release semantics
using a C-layout descriptor and an external non-unwinding helper. It uses no
copied inferred source, inline assembly, embedded machine code, or transplanted
bytes. It is a cleanup ABI implementation, not a recovered public owning Rust
container. Its preconditions require a valid initialized descriptor and unique
live allocations; address capacity must not exceed `isize::MAX / 32`.
Wrapping multiplication expresses the observed shift; invalid descriptors
are outside the owning-type contract and are never passed to a real allocator.

Two rustc 1.95.0 object builds are identical. The complete Rust function is
52 bytes, matching all 44 non-relocation bytes of the complete target FDE.
Eight raw bytes differ: the four-byte GOTPCREL fields at offsets 25 and 46.
Those are the only masks, justified by actual compiler relocation records
for `release_allocation` (type 9, addend -4). The target slot is checked even
though its displacement bytes are masked. Raw source and target bytes,
hashes, disassembly, tool versions and flags are in `observations.json`.

Helper implementation equivalence is **not** established: the compiled Rust
helper is external, and tests substitute a recording callback. Allocator
behavior, unwind integration outside this FDE, original type invariants,
whole-node linkage and a full Hyper fork build remain open. No ELF identity
or runtime comparison with the captured target is claimed.

The offline Rust test runs 64 descriptor cases spanning zero/one/nonzero and
maximum valid capacities, empty/exhausted cursor shapes, ordered dual releases,
zero flags and untouched descriptor fields. Callback inputs are synthetic
non-dereferenced values; tests execute only newly compiled Rust. Seven static
controls reject changed branches, element scale, field access, helper slot,
compiled scale, shortened extent and extended extent. These are separate from
the whole-artifact digest check.

## Replay and validation

Run from repository root on Linux x86-64, with installed rustc 1.95.0,
Python, pyelftools, Capstone and GNU readelf:

```sh
python3 -B research/work-items/RE-001-i11388-w12n47-remote-cleanup/replay.py
(cd research/work-items/RE-001-i11388-w12n47-remote-cleanup && sha256sum -c MANIFEST.sha256)
```

No required arguments, Cargo dependencies, historical Git objects or public
source checkout. The optional `--record` writes observations; default replay
compares against them. Temporary compilations stay beneath this packet and
are removed. The captured artifact is read as data and never executed.

`two-paths.log` records successful default replays at two distinct isolated
absolute checkout paths, each containing only `cleanup.rs`, `replay.py`,
`observations.json` and the required target artifact. The objects and recorded
observations remained identical. `replay.log` records focused tests/comparison.
`doctor-verify.log` and `reproduce.log` record passing `make doctor verify`
and `make reproduce`; doctor still reports exact rebuild readiness false.

The repository-wide `make test` run was deliberately stopped after starting:
it enumerates 3,221 modules. `test.log` is the original partial output, and
`check-status.txt` records its termination status. No full-suite success is
claimed. Before termination, `test_abci_closure_115.test_verify_self_test`
failed because the unchanged checkout lacks `work/index/node-115-fde.tsv`.
The failure output is retained; the new replay does not need that generated
index. `make catalogue-check` exited 2 because the unchanged
`research/catalogue/byte-coverage.json` is stale; its raw output is retained.
The suite exited 143 on deliberate termination. Final packet manifest
verification and staged `git diff --check` passed before commit.

Next: obtain the official pinned public Hyper source within the authorized
checkout, compare its real remote drop glue, then close the allocator helper
and integrate the private remote ownership type with the existing constructor.
The full #11388 / #3929 acceptance criteria remain unfinished.
