# RE-002: leaf removal in the L1 vote map at 0x35a9e60

- Component ID: foundation (rust-alloc dependency code)
- Target: artifacts/node/115/hl-node, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Issue: #3929
- Claim status: observation (code bytes outside relocation fields); type names are inferred
- Scope: one FDE extent, `0x35a9e60..0x35aad26`, 3,782 bytes. No linking or whole-ELF claim. No progress gate is requested.

This is `Handle<.., Leaf>::remove_leaf_kv` for `BTreeMap<K, V>` with a 0xb0-byte key and a 0x80-byte value, compiled
for the `retain` caller. All 3,614 bytes outside 42 relocation fields are equal.

## Observations

- Call path: `ExtractIf::next` `0x3877970`, `remove_kv_tracking` `0x35b90c0`, `0x35a9e60`. The first is the vote expiry
  of [RE-001-i3917-bridge-retain-predicates](../RE-001-i3917-bridge-retain-predicates/), which gives the row layout.
- The closure's `unwrap` Location is `btree/map.rs:2219:70`, the `retain` and `extract_if` path, not `remove`.
- `bulk_steal_left` `0x3527770` and `bulk_steal_right` `0x352cc80` are called out of line. Both are reproduced by this
  build too, but their windows stay with the packet that registered them.

## What decided the bytes

The parent probe gives 3,680 B with other register allocation. With 2 codegen units and six more users of the pair
(`harness/main.rs`) the body is equal. Which of these changes is needed was not isolated. The drivers were found by random search;
they are not claimed to exist in the node. `harness/base.rs` drops the allocator stand-in of the parent probe,
because this probe links tikv-jemallocator.

## Reproduce

Static only; nothing captured or built is run. Needs Rust 1.95.0 and the crates of `harness/probe.lock` fetched.

    p=research/work-items/RE-002-node115-vote-map-leaf-remove
    bash $p/build.sh "$w/a"
    python3 -B $p/match.py "$w/a" | diff - $p/offline.log
    python3 -B $p/register.py

Two clean builds gave the same output. `match.py` is that of RE-002-node115-hyper-client-objects and rejects a changed
byte, a shifted extent and an omitted field.

## Limits

- One operand is unequal: the unwind path drops the pair through `0x34a4020`, which is 66 B in the node (it calls the
  key and value drops) and has another body here. The variants inside key and value are stand-ins with the right size.
- Four operands are not bound: three `sdallocx` calls and `_Unwind_Resume`.
- The unwind record is equal outside padding.
