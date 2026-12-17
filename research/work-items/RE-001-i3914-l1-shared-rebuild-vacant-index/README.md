# RE-001 #3914: token-ID vacant insertion

Component: l1-shared. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `b3b10d332`. Independently authored MIT Rust; static inspection only.

## Gap and implementation

The original derivation crate models only key membership. The subsequent
`RE-001-node115-tokenid-tree-value` packet established that tree and ring store
an index beside the ID, but explicitly supplied no Rust implementation.
The new `src/node115-token-id/src/vacant_index.rs` implements the complete
vacant-position adapter at `0x3f19f10`: consume a tree vacant entry or a ring
position/key, insert the supplied u64, and return an occupied position. A safe
value projection makes the returned position usable by callers. The caller
must already have established key absence and the sorted ring insertion index.
The adapter does not invent container conversion, ID derivation or policy.

Round 7's owner-name lookup (596360f74) and round 6's name-gate changes
remain untouched on their original branches. The component catalogue already
compares the greater-address ring insertion (`0x454caa0`) and value accessor
(`0x3f1a750`), and the tree insertion (`0x3706900`). The intervening adapter
`0x3f19f10` has no comparison on this base. This is a distinct implementation
at the registration caller's direct call edge, not another owner lookup.
`research/catalogue/seed-candidates.json` provides no additional seed items.

The old derivation packet pins the crate root. As with the pending owner module,
this new module is compiled by path in its integration test and directly for
comparison; it is not exported by the production crate root. No pinned files,
shared registry, dependency manifest, previous evidence or gates are changed.

## Observations and interpretation

`observations.asm` retains instruction bytes and ELF virtual addresses for four
complete small helpers, plus the bounded caller excerpt. `records.json` binds
those bodies and their CFG/call edges to the full target digest. Replay decodes
actual .eh_frame FDEs, checks complete instruction decoding and internal branch
destinations. These extents are not inferred from comment seeds:

| Body | FDE range | Role |
| --- | --- | --- |
| New adapter | `0x3f19f10..0x3f19f9d` | Dispatch and occupied-result construction |
| Tree callee | `0x3706900..0x3706a1e` | Store ID/index through vacant BTree entry |
| Ring callee | `0x454caa0..0x454cb9d` | Insert 24-byte ID/index row |
| Value accessor | `0x3f1a750..0x3f1a7b3` | Borrow the inserted u64 |
| Caller | `0x3c48b40..0x3c49212` | Registration; only `0x3c48fdf..0x3c49000` retained |

The caller loads RDX from `[rsp+8]`, passes its vacant position at `rsp+0xa8`
and its output buffer at `rsp+0x60`, calls the adapter at `0x3c48ff1`, then
passes that output to `0x3f1a750`. The adapter tests the first input word:
zero takes the ring branch; nonzero copies 48 bytes to the tree callee.
The ring branch copies all 16 key bytes from input+24, writes all of RDX into
row+16, calls `0x454caa0` with the ring and logical insertion index, and returns
a zero tag with the same ring and index. The tree branch returns the callee's
occupied-position words. These are machine observations; `ID`, `index` and
`vacant/occupied` are contextual names supported by the registration path and
Rust dependency comparisons, not recovered source names.

The ring callee rejects index > length before mutation, grows at capacity,
shifts the shorter side (prefix on equality), computes the wrapped slot,
increments length, and copies 16 key bytes plus the 8-byte value. Tree insertion
saves RDX in R15; its empty-root path stores R15 at `node+0xb8+slot*8`, with
16-byte keys and capacity 11. The nonempty path passes the same index in RCX
to `0x34f9d60`. The existing tree-value packet establishes that recursive store;
this packet does not newly claim full recursive-tree equivalence.

## Build comparison and limits

Two separate compiler-output directories produce the same **122-byte** Rust
adapter versus the target's **141 bytes**. `records.json` retains all original
and compiled bytes and real ELF relocation records. No bytes are transplanted,
truncated, aligned across the size difference, or masked. Denominator: one
adapter attempted; zero raw-equal, zero relocation-qualified, one extent mismatch.
The other three target bodies are dependency/accessor context, not new coverage.

Source relocation offset 53 is PLT32/-4 to BTree VacantEntry::insert_entry;
offset 90 is PLT32/-4 to VecDeque::insert_mut (the current standard library
implementation underlying insert). Original direct operands at `0x3f19f45`
and `0x3f19f79` resolve to `0x3706900` and `0x454caa0`. They are contextual
callee correspondences, not relocation-qualified byte matches. The candidate
writes the tree occupied result directly to the caller's output, whereas the
target stages it on the stack and shares a final output-copy block. The shorter
candidate cannot be registered as a 141-byte match. Original compiler context,
allocator/panic and unwind equivalence, native representation stability,
recursive dependency closure, registration integration and whole-ELF identity
remain open. No full component identity or gate advancement is claimed.

## Replay and checks

From repository root, without arguments or tracked-file writes:

```sh
python3 research/work-items/RE-001-i3914-l1-shared-rebuild-vacant-index/replay.py
```

Output goes under ignored `work/round8-40-replay`. The optional `--record` mode
was used only while authoring this new packet. Rust 1.95.0, edition 2021,
opt-level 3, 16 codegen units for the object comparison; no other optimization
flags. Cargo is locked, offline, and limited to two jobs. No new dependencies.
Compiler version is retained in records; Python/Capstone/pyelftools versions
are retained in validation.txt. Builds use repository-relative source paths,
so moving the checkout does not change an embedded absolute source path.

Three new tests exhaust capacities 1..24, every physical head, length and
insertion position, four index values including u64::MAX, and assert >1,000
actually wrapped shapes. They compare every neighbor and the borrowed result.
The tree test inserts 512 distinct 16-byte IDs in descending order, exercising
empty-root, leaf and split behavior, and checks the complete map after each
insertion. Invalid ring indices length+1 and usize::MAX panic without mutation.
These execute authored Rust only, not the captured binary. Five static controls
reject wrong FDE bounds, callee, caller value load, full digest and opcode.

`make doctor verify`, `make reproduce`, and the full token-ID crate tests in
debug/release passed. Validation output is retained in `validation.txt`; verbose
baseline logs are under `work/round8-40`. The first replay failed because its
caller-argument assertion used incorrect offsets/order. Fresh objdump inspection
corrected the assertion to the actual six instructions, then replay passed.
The failure was not waived. Full repository suite/catalogue and publication are
coordinator-owned.

Next: resolve the preserved crate-root pin to integrate the insertion module,
and recover the original codegen context needed to reproduce the 141-byte
adapter with its actual dependency bodies. Representation selection/conversion
and the complete registration path remain separate outstanding work.

## Resumed validation

Resumed on the existing branch without merging or rebasing. The previous
owner-name recovery is committed on its separate branch; no vacant-insertion
commit or file was found in the inspected origin/main. Replay now allocates
new object-output directories on every invocation, preventing prior object
files from participating in the two-build comparison. The source paths and
recorded comparison remain unchanged.
