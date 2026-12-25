# RE-008 #3926 · Does pruning retain batches carried by any pending block?

Consensus, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 9c91714319 plus [the tree iterator](../RE-008-node115-mempool-tree-prune/).
Static, ELF VAs, exclusive ends. One first-party FDE, no gate request.

## Observations

The [candidate list](../RE-008-node115-consensus-owned-inventory/candidates.tsv)
labels 0x2e210f0 caller-only. FDE 0x11b2548 spans 0x2e210f0..0x2e215e6.
At 0x2e18ce0 and 0x2e18e69 the caller starting at 0x2e157c0 calls this
entry directly. At 0x2e179b0 that caller also references the relocated
Location for node/src/consensus/mempool.rs line 516 column 38. Another
direct call at 0x2e1fdca comes from 0x2e1f9b0. [Trace observation 39](../RE-008-node115-consensus-multistep-trace/README.md)
identifies the argument as state+0xb8 and records the release of an
uncarried batch. The trace and call sites support consensus allocation.

* 0x2e21101 bypasses the entire operation for zero length at +0x200.
  The map starts at +0x1e8. The second map at +0x208 supplies either
  tree cursors or two spans with 408-byte stride. At 0x2e2121e the
  [collector](../RE-001-node115-flat-value-set/) receives that iterator.
* The first map selects [deque retention](../RE-001-node115-deque-expiry/)
  at 0x2e2129f or repeated [tree extraction](../RE-008-node115-mempool-tree-prune/)
  at 0x2e21426. The latter finishes on the high-bit sentinel at +32
  and otherwise passes the 72-byte value to 0x2dfd4b0 at 0x2e21492.
* Both paths recheck the representation and compare length with 32,
  at 0x2e212ae and 0x2e214a9. Only a tree below 32 is taken and
  collected at 0x2e2133c or 0x2e21533. The new deque has head zero.
  The two landing pads at 0x2e215a2 and 0x2e215a7 install the replacement
  on an unwind from dropping the old tree. Normal and exceptional exits
  release the collected set at 0x2e2158b and 0x2e215d3 respectively.

## Interpretation and comparison

[probe.rs](probe.rs) projects values from both [L1Map](../../../src/node115-base/src/l1_map.rs)
representations and flattens the copied 32-byte keys into a BTreeSet.
Membership keeps each batch. Both the group witness and the additional
map users for compiler context adapt the MIT [group removal probe](../RE-001-node115-group-removal-2dcc970/).
The action destructor and block tail are layout witnesses. These do
not establish original source types.

The earlier iterator probe gave 1253 bytes for this 1270-byte caller.
Separating demotion, using distinct map operations and matching directly
on the two value iterators now reproduce all 262 instructions. Two
builds agree on the whole STT_FUNC, fields, frames and helper bodies.
[bodies.bin](bodies.bin) is unmodified compiler output. The [census](census.json)
records 1222/1270 raw, 1222/1222 fixed and 1270/1270 after placement.
The only fields are eleven PLT32 calls and one GOTPCREL call, each
four bytes with addend -4. [offline.log](offline.log) lists all symbols,
offsets and destinations. The unwind PLT resolves through 0x64ee178,
and 0x64df4c0 relocates to 0x1680cab. No in-body dynamic relocation
or vtable reference was found. CFI and LSDA agree, excluding frame
placement, personality displacement and trailing CFI padding.

The distinction between selecting and applying the predicate matters.
Inverting membership leaves the caller bytes identical and changes
the linked iterator from 791 to 778 bytes. The positive build requires
the exact previously verified 791-byte compiler body and its two call
roles. Including length 32 in the demotion test changes just offsets
449 and 956. Removing the empty-map shortcut grows the body to 1313.
One-byte truncation, extension and all 1270 single-byte bit-zero
mutations fail placed equality.

## Reproduce

From the repository root, Linux x86-64, rustc 1.95.0 with LLVM 22.1.2,
Python 3, Capstone and pyelftools. The object builds use the sysroot,
O3, PIE, 16 codegen units and checked arithmetic. No captured execution.

```sh
p=research/work-items/RE-008-node115-mempool-prune
(cd "$p" && sha256sum -c MANIFEST.sha256)
rustfmt +1.95.0 --edition 2024 --config skip_children=true --check "$p/probe.rs"
bash "$p/build.sh" >work/mempool-prune-replay.log
cmp "$p/offline.log" work/mempool-prune-replay.log
python3 -B -m pytest -q tests/test_node115_consensus_multistep_trace.py
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

## Remaining gaps

Seven distinct internal helpers were compared separately in the same
build. Only 0x239bb30 and 0x246df60 agree outside their relocation
fields. The collector, deque filter, tree conversion, group release
and set destructor differ in extent. No helper credit. Full helper
linkage, personality, data placement, original build and whole-ELF
identity remain open. Next reproduce 0x235c990, whose 854 bytes
exceed this build's 757, including cleanup of the draining iterator.
