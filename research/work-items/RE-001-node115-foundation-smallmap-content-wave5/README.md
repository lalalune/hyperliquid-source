# RE-001: Node #115 `foundation` `SmallMap` `ContentDeserializer` / `FlatMapAccess` Wave 5A

- **Target:** Linux x86-64 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component:** `foundation` (`base/src/small_map`)
- **Toolchain:** Rust `1.95.0` (`x86_64-unknown-linux-gnu`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `codegen-units = 16`), offline `--locked`, `0` `crates.io` registry entries in `Cargo.lock`
- **Matched Windows:** `156` previously unregistered `#115` `.eh_frame` FDEs / `94,148 B` (`86,116/86,116 B` = `100.00%` non-relocation bytes equal, `2,008` relocations verified, `0` non-reloc diffs, `0` extent mismatches):
  - **`148` pure first-party `foundation` `small_map` FDEs / `91,918 B`** (`MapVisitor::visit_map` and `MapVisitor::visit_seq` instantiated via `serde::__private::de::{ContentDeserializer, ContentRefDeserializer, FlatMapAccess}` for both `serde_json::Error` and `rmp_serde::decode::Error` — `144/148` verified pointing directly to `.rodata` `"duplicate key"` in `#115`!)
  - **`8` dependency helper FDEs / `2,230 B`** (`rust-alloc` `VecDeque::shrink_to::Guard::drop` x3 + `vendored-crates` `rmp_serde` Result drop glue at `0x48587f0`, mislabelled as Guard::drop until RE-002-node115-core-owner-corrections-10, + `serde_json`/`rmp_serde`/`serde_core` callees, explicitly tagged with `"dependency"`).

## Key Binary Finding

Node `#115`'s `SmallMap<K, V>` `MapVisitor::{visit_map, visit_seq}` preallocates using `Vec::with_capacity(cautious::<(K, V)>(access.size_hint()))` with `MAX_PREALLOC_BYTES = 1024 * 1024`. In `serde_json::de::{MapAccess, SeqAccess}` (`size_hint() == None`), this optimizes away to `Vec::new()`; in `serde::__private::de::{MapDeserializer, MapRefDeserializer, SeqDeserializer, SeqRefDeserializer, FlatMapAccess}`, `size_hint()` returns the remaining slice/iterator length, emitting the `cmp $(1048576 / sizeof((K,V))), %rdx` clamp and `malloc`/`handle_error` preallocation prologue observed across `0x278b460` (`574 B`), `0x27a50c0` (`576 B`), `0x279b9d0` (`680 B`), `0x279b4e0` (`678 B`), and sibling `#115` FDEs.

## Reproduction & Verification

```bash
python3 research/work-items/RE-001-node115-foundation-smallmap-content-wave5/rebuild.py
python3 research/work-items/RE-001-node115-foundation-smallmap-content-wave5/rebuild.py --self-test
python3 -m unittest tests.test_foundation_smallmap_content_wave5_115
```
