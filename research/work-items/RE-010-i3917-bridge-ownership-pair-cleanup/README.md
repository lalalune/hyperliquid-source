# RE-010 #3917: bridge pair cleanup storage ownership

- Component: bridge event/state decode ownership, Linux x86-64 node #115.
- SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Revisions and overlap: `context.json`. Independently authored MIT packet only.
- Status: complete bounded static instruction contract; independent Rust layout
  and destructor tests; **source extent mismatch, no code identity claim**.

## Question and prior work

The vote-pair packet left all three excess-element cleanup callees opaque.
The new result resolves their storage ownership, including the middle copy's
previously unregistered 207-byte body. Existing 115-byte peer comparisons and
six dependency windows are not new comparisons. HEAD and the available
`origin/main` registry shards were searched by original start address.
The seed-candidates catalogue was consulted; it supplies no function-boundary proof.
No networking or target execution was performed.

The old vote-pair packet replays without drift. All five of its pinned inputs
match `origin/main`; the packet itself is absent there. Its original observations
are preserved untouched. The checkout was dirty with an unrelated byte-seq-reader
packet, so no branch switch, merge, reset or refresh was performed.

## Binary observations

Original ELF VAs, exclusive ends, actual `.eh_frame` FDEs:

| Cleanup body | Ring element cleanup | Tree cleanup |
|---|---|---|
| `0x1895890..0x1895903` (115 B) | `0x24f9fc0` | tail call `0x247ca00` |
| `0x301db20..0x301dbef` (207 B) | `0x458c6e0` | constructed iterator to `0x393a200` |
| `0x4869ef0..0x4869f63` (115 B) | `0x585b2c0` | tail call `0x5250060` |

The middle body is reached by the excess-element path at `0x30e6d0e` in
pair reader `0x30e64f0`. That incoming edge is prior ownership context,
rechecked here. No global caller census is claimed.

All three read the word at pair +0x68. `neg` followed by `jno` selects the
ring path for every value except `0x8000000000000000`. That sentinel selects
the tree path. This is an enum niche, not a signed-capacity validation check.
Only valid Rust instances are modeled; arbitrary capacities are not accepted
as safe inputs to the unsafe destructor.

On the ring path, the element cleanup receives pair +0x68. Capacity zero
skips storage release; otherwise the pointer comes from pair +0x70 and the
size is capacity times **96** (`shl 5`, then multiply by three through LEA).
EDX is zero. Both ordinary and exceptional exits use slot `0x64df4a0`.
The dynamic relocation is uniquely `R_X86_64_RELATIVE`, symbol zero,
addend `0x635de30`; the slot's file word is not treated as a loaded pointer.
The existing `RE-002-node115-jemalloc-source-link/linked-comparison.json`
registers `0x635de30` as `_rjem_sdallocx`. This is a binding to that allocator
boundary, not a new proof of its internals.

The middle tree path reads root at +0x70. A null root produces zero iterator
presence flags and length without reading +0x78/+0x80. For a non-null root,
+0x78 is copied to both iterator endpoint height fields, +0x80 becomes remaining
length, both endpoint indices are zero, and both presence flags are one.
The 72-byte iterator is at `rsp+8`; inactive empty fields remain unspecified.
It is passed to `0x393a200`. The outer body does not release tree storage a
second time. The two peers delegate this construction to their tree helpers.

`selected.tsv` is the entire bounded 207-byte middle body (57 instructions),
including its cleanup landing code. `observations.json` records actual FDE/LSDA
addresses, hashes, direct branch edges, external calls, indirect slots and
six dependency FDEs. All three bodies decode completely; direct branches must
land at decoded instructions or actual FDE entries. This does not establish
exception-table routing, complete helper behavior or indirect caller coverage.

## Independent Rust comparison and boundary tests

`probe.rs` independently models `(EventId, State)` with a quorum field and a
small-ring/large-tree map. Rust collections and drop glue come from the pinned
1.95.0 sysroot. No external crates or Cargo graph are needed. The names and
concrete key/voter types are layout representatives, not recovered generic
identities. The production allocator shim is an ABI comparison fixture; its
malloc implementation is not a complete aligned allocator and is never run.
Tests use `System` through an allocation-observation wrapper.

Two fresh complete source bodies and their real object relocation records
agree: **233 bytes**, versus the target's **207 bytes**. The full source hex
and relocation symbols are retained. There is no aligned comparison, discarded
suffix, mask, byte transplant or claimed raw/normalized equality. Failed
compiler-context experiments are recorded in `attempts.log`.

The two Rust tests check 23 valid layout/cleanup fixtures: 14 allocated rings
at lengths 0,1,2,63,64,65,129 with/without rotation, one unallocated empty ring,
and eight trees at sizes 0,1,2,11,12,64,65,129. They verify the pair size 0x88,
map offset +0x68, 96-byte row, capacity/length fields, tree sentinel and root
presence. Watched ring allocations are freed exactly once at capacity*96;
nonempty tree roots are freed exactly once. The rotated rings exercise both
contiguous and wrapped storage. Empty tree inactive fields are never read.
These are source tests correlated with static target facts, not target behavior
comparisons. Panic injection and allocator internals are not covered.

## Replay and validation

From repository root, with no required arguments:

```sh
python3 -B research/work-items/RE-010-i3917-bridge-ownership-pair-cleanup/replay.py
(cd research/work-items/RE-010-i3917-bridge-ownership-pair-cleanup && sha256sum -c MANIFEST.sha256)
```

Default replay authenticates #115 and pinned inputs, compares retained evidence,
builds two objects and a test binary in a fresh ignored `work/worker31/` directory,
and runs only the authored source tests. `--record` explicitly regenerates the
two observations files. Paths derive from the script; packet-directory replay
also works. Requirements: Python with Capstone/pyelftools, rustc 1.95.0 on Linux
x86-64; builds run sequentially. Object flags: opt-level=3, overflow-checks=yes,
codegen-units=1, edition 2021. Test opt-level=2. Tools are in the observation log.

Positive control: authenticated unmodified target. Negative controls reject
all 207 independent in-memory instruction-byte mutations and two valid-FDE but
wrong child destinations after authentication. Three start+1 boundary controls
are rejected. These check the static contract, not malformed runtime objects.
No corruption is executed and no target bytes are modified.

Doctor/verify, reproduce, root/packet replays, manifest verification and
`git diff --check` are recorded in `verification.txt`/`offline.log`.
Full suite and catalogue remain coordinator-owned. No existing source, prior
packet, shared registry, generated file or acceptance gate is changed.

## Remaining gaps

The middle Rust body remains an extent mismatch. Its exact compiler context,
all child/helper semantics, LSDA/CFI equivalence, concrete generic type names,
full request payload ownership and bridge identity remain open. The next bounded
question is to reproduce the middle cleanup's two outlining decisions while
preserving both complete helper bodies and their actual call bindings.
