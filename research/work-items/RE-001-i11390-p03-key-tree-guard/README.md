# RE-001-i11390-p03-key-tree-guard: the IntoIter cleanup guard 0x2433fc0 of the u64-keyed tree of RE-001-node115-user-key-trees, 1 window matches outside relocations

Issue 11390 (rust-core lane p03). Target node 115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result (from `offline.log`)

One window, 1,014 bytes, 977 raw-equal, newly registered in `dep-rust-core-p03.json` (component foundation,
dependency rust-alloc; the owner table gives `sysroot:alloc`):

| Window | Bytes | Raw-equal | Function |
|---|---:|---:|---|
| `0x2433fc0` | 1,014 | 977 | `drop_in_place::<<btree_map::IntoIter<K, V> as Drop>::drop::DropGuard<u64, Row>>` |

The window is a complete node 115 `.eh_frame` FDE equal to the rebuilt guard outside its 4-byte relocation fields.
`packet.py --verify` decodes every field from the target, checks its destination (the outer `dying_next`
`0x244c950`, the first tree drop `0x2474d20`, the second tree drop `0x2428250`, `_Unwind_Resume`, the
navigate.rs panic Location and the GOT slots) and rejects 974 one-bit changes outside the fields; a clean rebuild
gives the same body. The two `_rjem_sdallocx` GOT slots resolve to the allocator import, which the harness does
not link.

## Observed, inferred, open

Observed: `0x2433fc0` has one caller, `0x247325b` in the cleanup path of `0x2472e20`, the tree drop that
RE-001-node115-user-key-trees registered. That packet's README already reports this guard as equal outside the
fields (977/1014) but left it unregistered; no registry file covers the extent on main (4e38d87fb5).

Inferred: the harness is that packet's `probe.rs` as a Cargo crate (`opt-level = 3`, `codegen-units = 2`,
ThinLTO, overflow checks, tikv-jemallocator 0.6.0, the repository `src/node115-base/src/l1_map.rs`). `Row` =
`(L1Map<[u8; 20], u64>, BTreeMap<[u8; 20], ()>)` is a layout representative with a value stride of 0x38; the
original type names and the meaning of the u64 key are unknown. Without the inner
`IntoIter::<[u8; 20], ()>::next` user the guard is 174 bytes and the root 302 (control in `offline.log`); that
user is a build device, not a claim about the node.

Open: the real types and the first-party owner of the map.

## Build

Rust 1.95.0, edition 2024, std plus vendored tikv-jemallocator; compiled, never run.

```
sh research/work-items/RE-001-i11390-p03-key-tree-guard/rebuild.sh NEW_TARGET_DIR
python3 tools/run_tests.py --only tests/test_i11390_p03_key_tree_guard_115.py
```

2026-12-23 owner fix (RE-002-node115-core-owner-corrections-4): the core::ptr::drop_in_place glue window(s) 0x2433fc0 are now tagged dependency rust-core instead of rust-alloc (registry rule: drop glue is rust-core). The other windows of this packet keep their tags. No extent, body, relocation, label or count changed.
