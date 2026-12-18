# RE-001 #11359 / #3929: internal traversal of the native range iterator

Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component: node-runtime range-consumer dependency. All changes are confined to
this packet. Base and tools are in `scope.json`. New source is MIT.

## New bounded result

The complete iterator FDE `0x4e18c50..0x4e18dfe` has an independently authored
**typed Rust candidate**, including internal-tree traversal. Earlier
`RE-012-node115-gossip-range-iterator` covers the ring branch;
`RE-012-node115-gossip-tree-leaf-iterator` covers only zero-height leaves.
Neither establishes the internal ascent/descent path tested here. The complete
candidate comparison is an **extent mismatch: target 430, candidate 437 bytes**.
This packet does not claim identity or native behavioral equivalence.

The previous worker's inclusive endpoint `0x57f2c40` is excluded, including
its absent queued packet. The strict endpoint `0x57f2fb0` was also excluded
because `RE-006-i3915-range-partition` already compares it completely.
`scope.json` records the focused catalogue query (no row for this iterator)
and the available seed catalogue (empty). No shared catalogue is a replay input.

## Observations from the authenticated ELF

Addresses are ELF virtual addresses; `target.json` supplies exact file offsets,
full body hash, FDE/CIE records and the direct call at `0x5acca17` in the range
collector. `target.asm` preserves the full GNU disassembly, including error exits (trailing whitespace stripped).
No function boundary is inferred from adjacency or a source string.

The previously unclosed tree branch starts with a current node, depth and index.
At `0x4e18cc5` the index is compared to the node's u16 count at `+0x112`.
If exhausted, `0x4e18ce0` reads the parent at `+0xb0`; a missing parent takes
the panic exit. Each ascent increments depth and reads the child-position u16
at `+0x110`. It repeats until that position is less than the parent's count.

For the successor at that node/index, the value address uses a 16-byte stride.
If depth is nonzero, the next cursor follows the right child at
`node + 0x120 + 8*index`, then leftmost children at `+0x118` for the remaining
levels. The depth modulo eight selects a remainder loop; the bulk loop follows
eight edges per iteration. The value returned belongs to the selected internal
node, while the **next cursor** belongs to the descended leaf. Conflating those
two nodes would return the wrong record at internal-node boundaries.

At `0x4e18dc1..0x4e18dda`, the return key address is
`selected_node + 0xb8 + 8*selected_index`, the value address is
`selected_node + 16*selected_index`, and the cursor writes the descended node,
zero depth and either zero index (after descent) or old index plus one (leaf).
The end-node/end-index guard precedes traversal. No real rows are dereferenced
by this research tooling.

## Inference, implementation, and comparison

`probe.rs` models the three valid alternatives as Empty, VecDeque iterator and
BTreeMap range over a u64 key and opaque two-word value. These concrete source
names are inferred from layout/control flow and the independently generated
Rust code, not recovered private source. The candidate's tree code reproduces
the observed node offsets and traversal structure, but register allocation,
scheduling, branch offsets and extent differ. `candidate.asm`, `candidate.hex`
and `comparison.json` retain the actual result and object relocations.

No operands are normalized, no candidate is truncated, and no target bytes are
used to construct executable code. There is no aligned-byte or completion
credit. The candidate's two panic calls reference the standard library
`unwrap_failed`; native panic callee, source locations, linked relocations and
panic behavior are **not closed**. The whole ELF, caller types and ownership
remain unproven. Rust 1.95.0's installed licensed standard library supplies
collection traversal; no dependency source or inferred unlicensed code is copied.

The offline tests use only synthetic integer keys and opaque integer payloads.
They check empty/exhausted ranges, actual wrapped storage, duplicate ring keys,
u64 high-bit/extreme endpoints, row reference identity, and internal successors
in trees containing up to 2048 rows. Expected rows come from arithmetic sequence
construction, not a second call to the candidate iterator. Valid collection
storage and ordinary successful allocation are preconditions; malformed raw
pointers are not constructed. The tests do not claim all possible tree depths.

Thirteen operand corruptions are rejected with the whole-body guard bypassed.
A source mutation that changes tree traversal to `next_back` fails the same
boundary tests. This is a negative control on our tests, not target execution.
Fresh debug and optimized tests run in each of two independent builds. The
candidate machine-code body is identical between those builds.

## Reproduce

From a repository root containing the authenticated target:

```sh
python3 research/work-items/RE-001-i11359-w12n9-range-iterator/replay.py
python3 -O research/work-items/RE-001-i11359-w12n9-range-iterator/replay.py
(cd research/work-items/RE-001-i11359-w12n9-range-iterator && sha256sum -c MANIFEST.sha256)
```

No arguments, historical Git objects, whole shared crates or changing catalogues
are needed. Python with Capstone and pyelftools, GNU objdump for the retained
exports, and installed `rustc +1.95.0` are the tools. Build flags are
`--crate-type lib --emit=obj -C opt-level=3 -C panic=unwind`; tests additionally
use `--test` at opt-levels 0 and 3. No Cargo graph or external dependencies.
Replay locates the artifact from ancestors of its own path and uses temporary
build directories inside this packet, removed on exit. `isolation.log` records
replay from two isolated absolute roots containing only packet files and a
hard link to the read-only target input. `checks.log` records repository checks.

## Limits and next question

This advances one range-consumer dependency. Native block header height/range
**wire decoding remains incomplete**. It neither establishes the key as a
block height nor invents a height field in the header grammar. Request bounds,
header decoding, iterator construction, collection/refcounts, invalid raw
states, checkpoint slots and consensus signatures remain outside this packet.
No transactions, keys, services, captured binaries or peers were executed or
processed. No numerical credit, shared changes or full-scope gate requested.
Next: resolve the candidate's seven-byte extent difference and panic/data
bindings before any equivalence claim, then connect validated header fields to
the range constructor without assuming key ownership from layout alone.
