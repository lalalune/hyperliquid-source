# RE-012 / #3921: borrowed keys become an owned, sorted, unique response set

Component: info-api. Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference/source baseline: `b659f4b9efc79b7f76fd80ae79360d08b696bdea`
(`refs/remotes/coordinator/w10` at branch creation). Independently authored MIT
Rust. Static target inspection only; no captured execution. No gate request.

## New question and overlap

Recover the complete normal collector transition at `0x22bdb00`, left open by
worker 41's preserved selector commit `81f8578241d50ab3d4f50870ce3a534718763e74`.
That prior packet is absent from this synced snapshot; it was read through
`git show`, not restored or edited. Its selector body hash still matches the
current target; replay pins that hash to detect drift. No new selector claim.

Before authoring, packet README searches found no `0x22bdb00` implementation,
and parsed byte-window records contained none. The component catalogue assigns
read-only information requests to info-api; seed candidates supplied no matching
info-api record. No literal or inventory-derived claim is used here.
The earlier RE-008 history-key projection concerns another collector and builder
(`0x2506ac0`, `0x1cdcdb0`). The short sorter `0x26c8910`, large-sort helper
`0x36e2eb0`, and builder `0x1cf4750` already have dependency evidence. This packet
uses those dependencies, with an actual whole-body recheck of the builder,
and awards them no new credit. It resolves the previously open connection from
the info response's borrowed selector iterator to owned, unique 20-byte keys.

## Original observations

All addresses are original ELF VAs, mapped through PT_LOAD without rebasing.
`observations.json` retains actual FDE/LSDA addresses, complete collector branch
and call edges, bytes for 38 semantic anchors, dynamic relocations, and hashes.
`raw.txt` contains the bounded collector disassembly plus relevant dependency
instructions. FDE `0x22bdb00..0x22bdf99` covers 1,177 bytes, including cleanup.
All instructions decode across that extent; all immediate branch targets land
on instruction boundaries within their corresponding FDE. These checks support
the selected boundaries, not a whole-node function denominator.

- The collector copies the nine-word iterator to its own stack. Representation
  tag 2 consumes two pointer ranges in 20-byte steps; other tags call
  `0x2387b20`. Input descriptor storage is not advanced by the collector.
- An empty iterator writes output root=0 and count=0, leaving the middle word
  inactive. Nonempty input copies all 16+4 bytes into newly requested storage.
  Initial vector capacity is at least four elements, with checked 20-byte
  multiplication; subsequent reserve calls use the remaining-size hint.
- One row bypasses sorting; 2–20 rows call `0x26c8910` with initial sorted prefix
  length 1. At 21 and above, slot `0x64e4e08` resolves via an actual RELATIVE
  relocation to `0x36e2eb0`. The short sorter calls memcmp for 20 bytes and shifts
  only when the result is negative. Thus its order is unsigned bytewise
  lexicographic, not a native-endian integer comparison.
- The collector allocates a 0xe8-byte leaf, sets root parent and length to zero,
  and calls builder `0x1cf4750` with the sorted owned buffer. The initial
  lookahead tag is 2. Builder loops at `0x1cf4919..0x1cf49f7` coalesce adjacent
  equal rows by comparing the leading sixteen AND trailing four bytes; the
  `0xffff` equality masks cover all twenty bytes. On inequality it retains the
  next row as lookahead; end-of-input clears that state. It emits one row per
  equal run, writes all twenty bytes into a tree node, and increments count
  once at `0x1cf4895`. Differences in the final byte are not duplicates.
- The builder fills up to 11 keys in a leaf before its growth path, and frees
  the temporary vector using capacity*20 on normal completion
  (`0x1cf4c6d..0x1cf4c8c`). The returned root/height/count describe owned tree
  storage, not borrowed row pointers. Caller-owned input rows remain borrowed;
  the collector's scratch vector is temporary. This is local ownership proof,
  not enclosing request-lock or transitive purity proof.

The existing linked builder source body at offset 9,247 is independently
rechecked against all 1,713 target bytes on every replay. The semantic claims
above additionally use original instructions, rather than relying solely on
that packet's label. The selector's sole collector edge is checked from its
complete FDE. Original allocator/free slots are recorded; their implementations
are not newly reconstructed here. The collector and builder both have LSDAs;
exception-table decoding and unwinding equivalence remain open.

## Independent Rust and actual comparison

`model.rs` implements the whole normal collector operation using the observed
borrowed iterator and an owned `BTreeSet<[u8;20]>`. It copies the descriptor,
copies each key, and consumes those values into a sorted unique set. The native
tree traversal is an explicit unresolved `tree_next` dependency. Test code
substitutes a slice-backed cursor; it does not claim native tree traversal
validation. All ring fixtures use real live backing storage, aligned complete
20-byte ranges, and nonoverflowing addresses. Malformed pointers are never run.

The implementation depends on pinned Rust 1.95.0 core/alloc/std, with no external
crates or invented Cargo graph. Its Rust `BTreeSet` layout, allocator, growth and
panic behavior are not declared ABI-identical to the target. The target's
inactive empty output word is not asserted equal to Rust's initialized output.
These limitations prevent this model from being treated as a drop-in ABI shim.

Two optimized builds in separate directories, remapped to `/evidence`, produce
identical objects. Complete `collect_keys` symbol: **3,168 bytes**; complete
collector FDE: **1,177 bytes**. `comparison.json` preserves both body hashes,
object hash and all source-symbol relocations. `source-disassembly.txt` retains
actual compiler output. This is **extent mismatch**: no normalization, no
truncation, no transplantation and no aligned-byte or identity credit. Helpers
inlined differently by this build remain a compiler/integration gap.

Three Rust tests cover every split of representative lengths
0, 1, 2, 10, 11, 12, 20, 21, 22, 64, 65, 204, 205, 257; all twenty byte lanes
with values 1/127/128/255; duplicates across range boundaries; leading-byte
versus trailing-byte ordering; empty and singleton input; and 66 tree-stub
handoffs. A sorted-vector insertion oracle is independent of BTreeSet collect.
Tests preserve input descriptors/rows and check that returned values survive
input mutation and destruction. Fixtures are synthetic, not user runtime data.

Ten instruction operand mutations must fail semantic checks before any body
hash comparison. Four compiled Rust mutations (drop second span, erase final
byte, erase first byte, drop singleton) must fail assertions with exit 101;
crashes do not count. These are bounded corruption controls, not a general
malformed-pointer parser or target-execution comparison.

## Reproduce and results

From repository root, with no required arguments:

```sh
python3 -B research/work-items/RE-012-i3921-info-api-ownership-key-collector/replay.py
```

Replay verifies its manifest, target digest, FDEs/CFG, semantic anchors and
relocations, runs the dependency-body check, builds twice, compares complete
extents, executes three independent Rust tests, and rejects ten operand and
four Rust mutants. Temporary builds go under ignored `work/worker41-key-collector`.
`--record` is explicit authoring mode; default replay never updates evidence.
Python 3.12.3, Capstone 5.0.7, pyelftools 0.33, GNU objdump 2.42,
rustc 1.95.0 (59807616e). Flags: `--edition=2024 --crate-name key_collector
--crate-type lib -C opt-level=3 --emit=obj --remap-path-prefix <dir>=/evidence`.
Tests use `--test --test-threads=1`; builds are sequential (at most one job).

`offline.log` retains focused verification. Baseline `make -j2 doctor verify`
**failed**: doctor reported analysis_ready=true, but packet verification reports
`Packet file digest mismatch: src/clearinghouse/src/margin_tiers.rs` and make
exits 2. Target signatures, 39 imports and pins verified before that failure.
The unchanged baseline failure is retained in `baseline.log`; the full log is
`work/worker41-doctor-verify.log`. No bypass or repair was attempted. Whitespace
checks pass. Full suite/catalogue belong to the coordinator. `make reproduce`
is not applicable: no inventory or literal interpretation/change was made.

## Remaining gaps

Native tree traversal implementation/linkage; allocator and failure behavior;
LSDA/unwind equivalence; actual compiler/helper/layout identity; enclosing
request ownership, synchronization and response serialization. Next bounded
step: link the native iterator dependency and compare a collector build with
matching helper-inlining decisions. This packet does not complete RE-012,
info-api, or a full-scope acceptance gate.
