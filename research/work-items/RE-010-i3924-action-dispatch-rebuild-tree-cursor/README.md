# RE-010 #3924: native display-name tree cursor and core integration

- Component: action-dispatch; worker 18; static Linux x86-64 node #115 only.
- Target SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Parent/source base: `0575f4647eef6fc36521b42e7252cca7d8e9165c`.
- Main inspected before implementation: `42a0081a4` (fetched successfully).
- Final pre-commit main fetch: `432bf79d6e7fe10a6a022f9ce7d14f1ed4486f55`;
  no new cursor packet or competing native-layout implementation found.
- Claim: independent Rust native-cursor implementation, static ABI observations,
  deterministic synthetic integration checks, and an unmatched compiler comparison.
  No gate changes or whole-handler identity claim.

## Gap and overlap

The prior core-ownership packet left `0x23876e0` external, with a synthetic Pair
provider in its tests. This packet closes that provider's normal traversal logic
and links the recovered iterator to the prior independently authored Rust core.
Neither the target nor any extracted instructions are executed or emulated.

Inspected the latest main tree, action-dispatch implementation paths, the
original display-name-path and display-name-state packets, and the seed catalogue
(no inferred reference-address seeds). Main already contains a sysroot compiler
comparison for this same FDE in RE-002-node115-sysroot-imports-link: 530/538 bytes
match after its placements. That is acknowledged prior work, not new byte credit.
The new contribution is the explicit node/cursor ABI, independent traversal
implementation, and replacement of the synthetic iterator in core scan fixtures.
The existing logical BTreeMap crate does not expose this native layout. No shared
crate, registry, generated catalogue or earlier packet is modified.

## Replay

From repository root in the authorized Boat Linux checkout:

```sh
make doctor verify >work/worker18/doctor-verify.log 2>&1
python3 research/work-items/RE-010-i3924-action-dispatch-rebuild-tree-cursor/replay.py
sha256sum -c research/work-items/RE-010-i3924-action-dispatch-rebuild-tree-cursor/MANIFEST.sha256
```

Python 3.12.3 with pyelftools and Capstone 5.0.7; rustc 1.95.0
(59807616e 2026-04-14), GNU binutils 2.42. All builds are sequential, offline and
use the installed compiler, without a new crate or dependency graph. Scratch files
are confined to ignored work/worker18/tree-cursor. With no arguments replay
compares retained records and never writes tracked files. `--record` is the
explicit authoring mode used to initially generate those records.

The replay authenticates the entire target, original FDE and body, core caller
edge, complete instruction decoding/internal jump boundaries, outgoing calls and
opaque panic-location data. `original.tsv` retains only the 538-byte body.
`compiler.txt` retains compiler disassembly and actual ELF relocations.
`comparison.json` gives digests, original addresses, flags-related outcomes,
tool versions and unresolved bindings. The manifest also pins the imported
previous core implementation and the two repository ELF/FDE parsing utilities.

## Observations

Coordinates are linked ELF virtual addresses. Full FDE is
`0x23876e0..0x23878fa`; caller `0x2c76613` is a direct call within core FDE
`0x2c76380..0x2c766dc`. This is a focused call edge, not an all-caller census.

The iterator consumes a 72-byte state through RDI. The input words +32..+56
are untouched. It reads remaining count at +64 first; zero returns null RAX
without reading tag or node fields and without writes. RDX is unspecified on
this return, so the Rust Pair models it with MaybeUninit and tests never read it.
Nonzero count is decremented before validating the low **32 bits** of tag +0
against 1. The high tag bits are ignored on a resumed cursor.

| State field | Initial seed / resumed cursor |
| --- | --- |
| +0 | tag 1, tested as u32; initialized traversal rewrites full word to 1 |
| +8 | zero / current node pointer |
| +16 | initial root pointer / current height |
| +24 | initial height / current slot index |
| +64 | remaining item count |

With a zero current-node field, follow the root's first-child pointer for the
seed height, then initialize a leaf cursor at slot zero. Initial descent and
right-subtree descent are unrolled in groups of eight in the target. The Rust
model uses ordinary loops; compiler output remains independently produced.

| Node field | Observed load or returned address |
| --- | --- |
| +0 | parent pointer |
| +8 + 24*i | value descriptor address returned in RDX |
| +0x110 + 20*i | key address returned in RAX |
| +0x1ec | u16 parent-edge index |
| +0x1ee | u16 occupied-slot count |
| +0x1f0 + 8*i | child pointer |

When the current index reaches the node count, ascend to its parent, increment
height and use the child's parent-edge index as the candidate parent slot.
Continue ascending while that slot reaches the parent's count. A null parent
on this path invokes the invariant-failure helper. Otherwise return that
node's key/value addresses. For a leaf, advance its index by one. For an
internal slot, descend its right child and then first children to the next
leaf; store that leaf with height and index zero. No node contents are changed.

There are two outgoing native calls, both through RELATIVE slot `0x64df830`.
Call `0x23878e3` receives location `0x642fbc0` after missing-parent detection;
call `0x23878f2` receives `0x642e318` after invalid-tag detection. Both are
followed by UD2. The record retains the resolved target FDE/hash and hashes of
24 opaque bytes at each location. Source-level panic message/location contents,
transitive pointers and failure-helper semantics are **not** inferred or closed.

## Implementation and validation

`probe.rs` is MIT Rust authored from the target instructions. It covers normal
traversal and exposes the two failure contracts as an unresolved external
callback with distinct external location symbols. Its source types are an ABI
model, not recovered original Rust type identities. No assembly, target-byte
transplantation, placement, padding, truncation or normalization is used.

Two complete objects built with `--edition=2024 --crate-type=lib --emit=obj
-C opt-level=3 -C panic=abort -C codegen-units=1` are identical. The test-profile
function body also equals that candidate. Complete candidate length is **518**
versus **538** original bytes: extent mismatch, no aligned-byte percentage or
raw/normalized identity. Source relocations retain their original GOTPCREL
fields/addends for the two location symbols and the failure helper. Changes in
CFG, instruction scheduling and external location addressing remain unresolved.

53 manually selected instruction facts have individual one-byte corruption
controls with whole-image/body hash checking bypassed; all reject. These cover
the count/tag order, field widths, cursor initialization, traversal loads,
parent/child selection, return layout and cursor writes. They are focused facts,
not an exhaustive semantic proof of all instructions.

The authored test executable checks:

- 63 complete/prefix traversals, 3,693 returned key/value pairs against a separate
  recursive inorder builder. Leaf counts 0..11, varied branch counts and heights
  1..4, plus heights 7/8/9 exercise the native eight-step descent boundaries.
- Every return address and row ID, remaining count, preserved reverse cursor,
  repeated exhausted calls, and byte-for-byte unchanged node allocations.
- Zero count with deliberately unreadable node fields, a high-bit-tag control,
  and a resumed leaf cursor starting at a nonzero slot.
- Two subprocess failure fixtures check distinct callback location bindings and
  exit codes 71/72. They exercise authored Rust only, not native panic execution.
- Three fixtures link the previous Rust core to this real recovered iterator:
  duplicate `TWO`, case-distinct `two`, and length-filtered `fives`. Expected
  statuses are 0xe4/0x1a2/0x1a2 with 0/1/2 cumulative insert calls; all output
  canaries remain intact. Mutation and allocation helpers remain synthetic.

The synthetic tree builder intentionally allows underfull nodes and deep small
branching trees to test traversal boundaries; this does not claim those shapes
are accepted by the native mutation implementation. Tests assume valid readable
allocations, consistent parent edges/heights, and sufficient count/structure.
Invalid memory safety behavior is outside this task and is not investigated.

## Results and remaining gaps

Focused replay passed; compact original run output is in validation.txt.
`make doctor verify` passed with analysis_ready=true and exact_rebuild_ready=false.
No inventory/literal interpretation changed, so make reproduce is not applicable.
Full suite and catalogue integration remain the coordinator's responsibility.
The final verify checked 9,660 manifests and 70,616 entries. An ancillary
whitespace check initially rejected objdump trailing padding; the retained text
now strips trailing whitespace only, preserving instruction bytes and relocations.

This closes the normal iterator dependency in the recovered core's scan tests;
it does not establish native differential behavior, source integration, original
Rust aliasing/type provenance, allocator closure, panic/unwind closure, full
handler identity or whole-ELF identity. No acceptance gate change is requested.
Next concrete question: replace the core's synthetic erase/upsert callbacks with
validated native-layout mutations, retaining traversal and ownership checks.
