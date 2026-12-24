# RE-001-i11390-p03-btree-vec-drops: four `BTreeMap<K, Vec<E>>` drops match outside relocations

Issue #11390 (rust-core lane p03). Target node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result (from `offline.log`)

| #115 window | Bytes | Raw-equal | Element | Field drop at +0x10 | Component |
| --- | ---: | ---: | --- | --- | --- |
| `0x247b8b0` | 372 | 333 | 0x148 B | `0x2309b80` | foundation |
| `0x5249c70` | 372 | 334 | 0x148 B | `0x5b1d0f0` | foundation |
| `0x247ed90` | 372 | 332 | 0x160 B | `0x23001a0` | evm |
| `0x524b5d0` | 372 | 334 | 0x160 B | `0x5b11010` | evm |

Total 4 windows, 1,488 bytes, 1,333 raw-equal. Every window is a complete #115 `.eh_frame` FDE; each rebuilt body
has the same length and is equal outside the 4-byte relocation fields. `packet.py --verify` checks every masked
field destination and rejects 1,328 one-bit changes of the unmasked bytes. A fresh rebuild (`rebuild.sh`) gives
the same four bodies. 0x247ed90 and 0x524b5d0 are newly registered. 0x247b8b0 and 0x5249c70 were registered meanwhile by
RE-001-node115-map-drop-owners, so `plan.json` marks them `registered_elsewhere` (evidence only).

## What the functions are

Observed: each is `core::ptr::drop_in_place::<BTreeMap<K, Vec<E>>>` with alloc 1.95.0 `<BTreeMap as Drop>::drop`
and `<IntoIter as Drop>::drop` inlined. It calls `IntoIter::dying_next` (`0x2445e60`, `0x51de1f0`, `0x24432e0`,
`0x51dcf80`), drops each `Vec<E>` in place (loop over the elements calling the drop of the field at `elem + 0x10`,
then `sdallocx(ptr, cap * size_of::<E>(), 0)` through the GOT) and has a cleanup pad that finishes the elements,
frees the buffer, drops the `DropGuard` (`0x2433a10`, `0x51bd5e0`, `0x2435500`, `0x51bfb90`) and resumes unwinding.

Inferred from the layout: the B-tree value slot of index i is at `node + 8 + 24 * i` (values right after the
parent pointer) and the internal node is 0x1f8 bytes (`dying_next` frees 0x1f8 for internal nodes), which fits a
12-byte, 4-aligned key without drop glue. E is 0x148 or 0x160 bytes; its first 16 bytes have no drop.

Not identified: the real key and element types. The harness uses layout-equivalent stand-ins (`K([u32; 3])`,
`T([u64; 2], TI)` with `repr(C)` and `TI` an enum plus padding). `0x23001a0` is registered elsewhere as the HyperEVM
`TransactionSigned` drop, so the 0x160-byte element of `0x247ed90` likely carries a signed transaction at +0x10; the
callers of the 0x160 pair include MessagePack decoders of `alt_evm_decode::node::BuildBlockContext` and `Mempool`
(evm), those of the 0x148 pair include `family_b::misc::ActionDelayer` decoders and `Result<VecDeque, BTreeMap>`
drops (caller scan in `offline.log`). The owner of the 0x148 element (`0x2309b80`, 4,242 bytes, uncompared) is open;
the windows carry `dependency: rust-alloc` because the code is the generic alloc implementation.

## Build

Rust 1.95.0, `opt-level = 3`, `lto = "thin"`, `overflow-checks = true`, tikv-jemallocator 0.6.0 (vendored paths),
`-Csave-temps`, and **`codegen-units = 2`**. Negative control in `offline.log`: the same source at codegen-units 1
gives 371-byte bodies (the Vec pointer stays in a register instead of being reloaded after the element loop, and
the GOT load of `sdallocx` is not hoisted). In exploratory builds (not logged) codegen-units 4 and 16 made the drop
a 5-byte tail jump. The codegen-unit count is a harness setting that reproduces the node inlining split; it is not
a claim about the node build settings.

Masked relocation fields are decoded from #115 and their destinations checked against the names in the rebuilt
object (see the `packet.py` docstring); they are not predicted by a link.

## Reproduce

```
sh research/work-items/RE-001-i11390-p03-btree-vec-drops/rebuild.sh NEW_TARGET_DIR
python3 -B research/work-items/RE-001-i11390-p03-btree-vec-drops/packet.py --verify
python3 tools/run_tests.py --only tests/test_i11390_p03_btree_vec_drops_115.py
```

2026-12-23 owner fix (RE-002-node115-core-owner-corrections-4): the core::ptr::drop_in_place glue window(s) 0x247ed90, 0x524b5d0 are now tagged dependency rust-core instead of rust-alloc (registry rule: drop glue is rust-core). The other windows of this packet keep their tags. No extent, body, relocation, label or count changed.
