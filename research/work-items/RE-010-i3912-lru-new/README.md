# RE-010 (#3912): lru 0.16.3 LruCache::new at 0x24a5d60

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF virtual addresses. The node was only read, never executed.

## Result

One 285-byte function of #115 (0x24a5d60..0x24a5e7d, complete .eh_frame FDE) is equal outside its
linker relocation fields to `lru::LruCache<K, V>::new` from the published crate lru 0.16.3, built in
`crate/` with rustc 1.95.0, ThinLTO, overflow checks, 2 codegen units, tikv-jemallocator 0.6.0,
hashbrown 0.16.1 and foldhash 0.2.0 (std). The comparison is on the linked executable
(`--emit-relocs`, `--no-relax`); `offline.log` holds the raw output.

Of 11 relocation fields, 8 destinations are shown equal by content (callees by complete body,
among them hashbrown `RawTable::with_capacity_in` 0x2a34d20 and `drop_inner_table` 0x2a349b0).
Three are unproven: the two thread-pointer offsets of the foldhash per-hasher seed (#115 -0x578,
rebuild -0x38; local-exec TPOFF32 in both) and the GOT pointer to the foldhash global seed (0x64dfa78).

## Observations

- The body draws a foldhash `RandomState` (stack address folded with the thread-local seed and the
  constants 0x13198a2e03707344 / 0xa4093822299f31d0, then the global seed checked for state 2),
  calls `RawTable::with_capacity_in(cap)`, boxes two 0x58-byte sentinel entries and links
  head.next = tail, tail.prev = head (offsets 0x38 and 0x30), storing cap at +0x28 of the cache.
- Direct callers in #115: 0x2aed824 and 0x2cb8e44 (next to node-runtime and consensus windows).
- RE-002-node115-data-objects/versions.tsv lists lru 0.16.3 and foldhash 0.2.0.

## Inferences

- K and V are a layout-equivalent representative, not the node's own types: an entry of 0x58 bytes
  with prev/next at 0x30/0x38 comes from a 20-byte, byte-aligned key and a 48-byte value
  (`[u8; 20]`, `[u64; 6]`), as an address-keyed cache would have. The body depends only on
  these sizes and alignments.
- The function is emitted as its own address-taken monomorphization (fn pointer in main.rs).
  In scratch builds a wrapper that inlines it drops the sret value from rax and uses other stack slots.

## Not established

- The real key and value types and the owning component of the two callers.
- Unit count: 1 unit gives 0x229 bytes and 4 or 16 units 0x127 bytes (control in `offline.log`);
  2 gives 0x11d. This is a property of this one-crate build, not a claim about the node's partitioning.

## Reproduce

    python3 research/work-items/RE-010-i3912-lru-new/verify.py
    python3 research/work-items/RE-010-i3912-lru-new/verify.py --build

The first checks the committed body against the node; the second also rebuilds (needs crates.io or a cargo cache).
