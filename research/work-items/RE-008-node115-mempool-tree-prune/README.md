# RE-008 #3926 · Which pending batches survive tree-backed pruning?

Consensus call path, rust-alloc dependency. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 435cc5d468. Static analysis, ELF virtual addresses, exclusive ends.
One relocation-qualified iterator. The surrounding function is still open.

## Observations

[Trace observation 39](../RE-008-node115-consensus-multistep-trace/README.md)
and the [deque filter](../RE-001-node115-deque-expiry/README.md) leave the
tree alternative to check. The [inventory](../RE-008-node115-consensus-owned-inventory/candidates.tsv)
lists 0x239bb30 as caller-only. The FDE starting at 0x2e157c0 references
node/src/consensus/mempool.rs line 516 column 38 at 0x2e179b0. Its calls
at 0x2e18ce0 and 0x2e18e69 and the cleanup call at 0x2e1fdca reach
0x2e210f0. This function checks length at +0x200, then calls the
[set collector](../RE-001-node115-flat-value-set/README.md) at 0x2e2121e.
The compact path calls 0x24c1880. The tree path repeatedly calls
0x239bb30 at 0x2e21426 and tests the returned word at +32 against
0x8000000000000000. On a populated result it passes the value at +32
to 0x2dfd4b0. Once exhausted it compares the map length with 32.

FDE 0xd06338 spans 0x239bb30..0x239be47. The 182 instructions are in
[offline.log](offline.log). The iterator takes the cursor from +24
and clears its node pointer. The outer node has its length at +0x482
and children at +0x488. The membership tree has length at +0x16a.
Its search compares 32 bytes through slot 0x64dfb50. Equality at
0x239bc37 continues traversal, advancing the leaf index at 0x239bd15
or descending from the next child at 0x239bc84. An empty membership
tree or a leaf miss reaches 0x239bd82 and decrements the outer length.
The call at 0x239bdb5 yields a 104-byte pair and a new cursor, saved
at 0x239be2b..0x239be32. Both exhaustion paths write the sentinel
at output +32.

## Interpretation and comparison

[probe.rs](probe.rs) models the hybrid maps using the repository's
[base implementation](../../../src/node115-base/src/l1_map.rs) and
the [72-byte admission layout](../RE-008-node115-mempool-admission/).
It keeps the batches referenced by at least one block. Rust lowers
BTreeMap::retain to an ExtractIf iterator yielding the removed rows.
The caller relocation selects the iterator from the same build.
Two compiles agree on the Rust symbol, complete section, relocations,
frame and enclosing body. The [census](census.json) records 783/791
raw and 783/783 fixed bytes. The only differences are two four-byte
fields with addend -4. GOTPCREL at +0xe3 resolves to the memcmp
GLOB_DAT slot. PLT32 at +0x286 resolves to the registered
[remove_kv_tracking](../RE-002-node115-thinlto-wave5-census/) at
0x1d5d160. Applying those displacements gives 791/791. The archive
holds the unmodified compiler bytes. No other masks. The CIE, range
and CFI agree excluding frame placement and trailing DW_CFA_nop.
No LSDA, in-body dynamic relocations or vtable references were found.

An 80-byte batch gives 794 bytes and the opposite membership predicate
gives 778. Shortening or extending the target by one byte and flipping
bit zero of each target byte separately all fail equality.

## Reproduce

From repository root on Linux x86-64, Python 3 with pyelftools and
Capstone, Rust 1.95.0 and LLVM 22.1.2. [build.sh](build.sh) uses the
sysroot only, O3, 16 codegen units, PIE and checked overflow. No
link or captured execution.

```sh
p=research/work-items/RE-008-node115-mempool-tree-prune
(cd "$p" && sha256sum -c MANIFEST.sha256)
rustfmt +1.95.0 --edition 2024 --config skip_children=true --check "$p/probe.rs"
bash "$p/build.sh" >work/tree-prune-replay.log
cmp "$p/offline.log" work/tree-prune-replay.log
python3 -B -m pytest -q tests/test_node115_consensus_multistep_trace.py
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

## Limits

The compiler emits 1253 bytes for prune against 1270 at 0x2e210f0.
The action and block tails are layout witnesses. The iterator cannot
establish their contents, destructor behavior, runtime libc binding,
original build configuration or integrated ELF identity. No caller,
helper or gate credit. Next isolate the tree-to-deque collection at
0x235c990 and compare the two demotion paths at 0x2e2133c and 0x2e21533.
