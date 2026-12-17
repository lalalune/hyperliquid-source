# RE-012 / #3921: vote response tree cursor advancement

Component: info-api; worker 41. Target: Linux x86-64 hl-node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference: `120f09890`, fresh `codex/verified-round8-41` from fetched main.
Static observations and independently authored MIT Rust; no gate request.

## Question and distinct scope

The previous vote-row-sort packet (`26ed82238`, preserved on the round-7
branch) left collector `0x2360db0` unresolved. This is its lowest-address
unresolved executable caller, below reader `0x2666fe0` and request closure
`0x2a59830`. This packet follows its direct calls to **tree next-entry helper
`0x238c6d0`**, rather than repeating the completed insertion sort. Searches of
all available commit history, packet READMEs, Rust source and parsed byte-window
records found no implementation/comparison of this body. Earlier subaccount,
unwind, spot-state-drop and spot-filter packets cover distinct bodies.
The current seed catalogue explicitly has no inferred address seeds.

The contribution is a complete independent helper for the established cursor
and node layout, with a source-backed semantic comparison of the entire normal
body and both error exits. It does not implement the enclosing collector,
nested response selector, tree mutation or whole API. Scope remains the open
full-code/data identity requirement; no full-component credit is claimed.

## Binary observations

Original ELF VAs, mapped through PT_LOAD; no guessed rebase. The full FDE is
`0x238c6d0..0x238c8fa`: **554 bytes, 127 instructions**. `observations.json`
records FDE/CIE/LSDA, full-body digest, all direct branch edges and dependencies;
`raw.txt` retains every instruction's original bytes without trailing spaces.
Decoding consumes the full extent, all branches land on instruction starts,
and both normal returns plus both nonreturning error exits are included.
The LSDA pointer is recorded, not decoded into an exception-identity claim.

The collector FDE `0x2360db0..0x23614a0` calls this helper at `0x2360e19`
and `0x2361155`; both continuations use the first result as an exhaustion
sentinel and the second as the value pointer. Reader `0x2666fe0..0x2667135`
calls the collector at `0x26670c7`. Replay pins all three actual call bytes,
their FDE ownership and five result-consumption instructions. Request-name
ownership is inherited as a lead from the existing query-map/vote-sort work;
no new literal inventory is interpreted here.

### Cursor transition

The cursor occupies nine words. Remaining count is at +0x40. Zero returns
RAX=0 without reading the tag, dereferencing a node or modifying the cursor;
RDX on that path is unspecified. Otherwise count is decremented **before**
checking the low 32 bits of the tag for 1. The high tag bits are not tested.

The active front is node +8, height +0x10, index +0x18. A null node means a
lazy root/height pair in +0x10/+0x18: follow child zero that many times, set
front to the resulting node and clear height/index. This initialization writes
the full tag word to 1. Active advancement preserves its original tag word.

If index is past the node's u16 length, follow parent pointers while increasing
height, replacing index with each child's u16 parent slot, until a parent
contains that index. A null parent on this path is an error. The result is
**key pointer = node + 0x580 + index*176**,
**value pointer = node + index*128**. The node metadata is parent +0xd10,
parent index +0xd18, length +0xd1a, children +0xd20. These offsets fit eleven
inline keys and values; that capacity/layout is inferred and is asserted by
Rust `offset_of!` tests, not recovered nominal type information.

For a leaf, advance index by one. For an internal entry, descend its right
child (index+1) and then child zero until the leaf, recording index zero.
Store the new front, height zero and index; words +0x20..+0x38 are untouched.
Both descent loops have residual-hop and eight-hop-unrolled paths. There are
no key comparisons, allocation, frees, reference-count changes or node writes.
The returned pointers borrow existing rows; ownership remains with the tree.
This establishes local read-only node access, not transitive API purity.

Both error exits call GOT `0x64df830`, whose actual R_X86_64_RELATIVE entry
points at `0x1680c10..0x1680c29`, then contain UD2. No calls occur on the normal
path. Rust uses explicit assertions for these errors. Exact panic text,
location records, panic callee and unwinding behavior remain unverified.

## Independent implementation and controls

`model.rs` implements the whole cursor transition with the native layout and
a two-pointer return; an empty result's second pointer is deliberately not
part of the comparison. The safe array bounds checks in this independent
implementation add checks not present in the target. The comparison domain
requires live nodes, consistent parent/child links, legal indices/counts and
no arithmetic overflow. Arbitrary corrupted pointers are not executed.

The oracle is a separate recursive in-order traversal over synthetic trees;
it does not reuse the cursor transition. Six Rust tests cover 216 lazy
root/leaf cases (depth 0..17, leaf length 0..11), nine branching trees, seventeen
deep two-sided trees (both unrolled descent paths), twelve already-active
frontiers, low-word tag handling, empty short-circuiting, unchanged payload and
reserved cursor words, and both invalid-state errors. Deep sparse trees are
structural boundary fixtures, not a claim that production trees admit empty
nonroot nodes or those heights with those row counts.

Replay checks 93 instruction anchors, complete CFG branch membership, caller
edges and the actual relocation. Ten operand-byte mutations fail semantic
checks before full-body hash comparison. Six separately compiled Rust mutants
must fail assertions with exit 101: wrong remaining decrement, parent slot,
right child, leaf increment, lazy depth and stored height. A signal/timeout
is never accepted as a passing control.

During development, changing a redundant REX bit did not change the decoded
ADD operand; the checker correctly accepted that instruction-equivalent
mutation. Controls now change the last operand byte. After adding active-front
fixtures, the stored-height mutant initially aborted (exit -6) before a useful
assertion. An immediate post-call height assertion now rejects it with 101
before any subsequent traversal; that original failed control was not counted
as validation. Final replay requires all six mutants to exit 101.

Two fresh optimized Rust 1.95.0 builds from **different source directories**
are identical. Source paths are remapped to `/evidence` for reproducibility.
The full source symbol is **609 bytes**, versus **554 target bytes**. This is
an explicit extent mismatch: no truncation, normalization masks, synthetic
bytes, compiled identity or byte credit. `comparison.json` preserves both
full-body hashes and all compiler relocation records; `source-disassembly.txt`
retains the complete source instructions. Dependencies are std/core only;
there is no invented Cargo graph or new dependency.

## Replay and validation

From any repository root with the authenticated artifact and installed tools:

```sh
python3 -B research/work-items/RE-012-i3921-info-api-ownership-vote-tree-next/replay.py
```

Python 3.12.3, Capstone 5.0.7, pyelftools 0.33, repository `tools/fde_extents.py`,
Rust 1.95.0 (59807616e). Flags: `--edition=2024 --crate-name vote_tree
--crate-type=lib -C opt-level=3 --emit=obj --remap-path-prefix <source-dir>=/evidence`.
Tests use `rustc --edition=2024 --test` and one test thread. Builds are sequential
(at most two allowed jobs). Only independent Rust tests execute; target access
is static. Default replay uses temporary directories under ignored
`work/worker41-round8/`, does not rewrite tracked files and needs no arguments.
`--record` is an explicit packet-authoring mode, not needed for verification.
`offline.log` records the default replay.

Pre-commit fetch advanced main to `862c4a7a0`; fresh source/packet and parsed
byte-registry searches found no overlapping helper comparison.

Baseline `make doctor verify` passed, including 39 imported files and 10,042
packet manifests. Final `make -j2 doctor verify` passed (exit 0), verifying
39 imports, 10,062 packet manifests and 72,976 entries; the log is
`work/round8-41-doctor-verify-final.log`. Default replay and manifest verification
passed. Full suite/catalogue validation belongs to the coordinator.
No inventory/literal analysis is changed or interpreted, so `make reproduce`
is not applicable. No source integration, registry or previous packet changed.

## Remaining gaps

Exact source/target compiler identity, panic metadata and callee closure,
complete collector allocation/cleanup, deep row clone `0x2337c00`, nested
selector `0x26994a0`, large-row sorting and final response serialization remain
open. Next useful body: nested selector `0x26994a0`, called twice by this same
collector. The reconstructed iterator supplies borrowed key/value addresses;
it alone does not establish snapshot locking or the whole request contract.
