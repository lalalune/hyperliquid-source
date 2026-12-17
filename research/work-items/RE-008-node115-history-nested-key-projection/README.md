# Materialize the short nested key set in the execution-history producer

HL115-022/024, Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The [producer](../RE-008-node115-execution-history-producer/README.md) left 0x22bad90 opaque both at first-history row+8 and at state+0xf08. The [comparison study](../RE-008-node115-execution-order/README.md) accepts logical 20-byte keys. The [sub-deployer study](../dex-registry-sub-deployers-115/README.md) and [support study](../RE-017-node115-digest-support-gate/README.md) identify the same source iterator for other consumers. This contribution connects the physical nested nodes to the logical sequence for the short-sort branch, independently of the outer history rows in #7984.

0x2387b20 consumes a remaining-key count, descends the first edge, visits internal separators, and advances into the next child. Keys begin at node+8 and occupy 20 bytes. The u16 parent-edge and node length are at +0xe4 and +0xe6, and children start at +0xe8. In 0x2506ac0 each returned key is copied as sixteen bytes and four bytes, then the output cursor advances by twenty. The producer reserves count × 20. Zero keys bypass allocation of the result tree. One skips sorting. For 2–20, 0x26c8910 compares twenty bytes through the imported memcmp and shifts strictly smaller keys left. Count 21 selects the separate helper at 0x4f3cef0.

0x1cdcdb0 compares all sixteen leading bytes and all four trailing bytes while coalescing adjacent equals, appends each distinct key to the tree, and updates the output count. The Rust projection returns the logical keys in the resulting order for the existing comparator. It does not reproduce allocated node addresses, allocation failure, long sorting or destructor effects.

From the repository root with Capstone 5.0.7 and the #115 ELF:

```sh
python3 -B research/work-items/RE-008-node115-history-nested-key-projection/verify.py
cargo test --locked --offline --manifest-path src/node115-execution-order/Cargo.toml
```

The verifier checks six indexed ELF extents, the descriptor and value operations in both paths, the dynamic symbol identity and the separate long-sort relocation. Tests project twenty keys from a two-level tree, including its internal separator, pass them to the existing comparison API, and reject an incorrect count. A synthetic irregular leaf distinguishes short-sort and exact-duplicate compaction, including keys differing only in their twentieth byte. Such order is a branch control, not a claim about valid application tree insertion.
