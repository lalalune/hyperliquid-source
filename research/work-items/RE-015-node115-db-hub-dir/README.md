# RE-015: node #115 storage db_hub directory, a STATIC_CONFIG consumer (0x57c4420, 508 B), relocation-qualified rebuild

Issue 3909 (constants identity gate: consuming code references). Component of the window: **storage** (inferred, see Ownership).
Target `artifacts/node/115/hl-node`, S#-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only; the node is never executed.

## Result

- FDE `0x57c4420..0x57c461c` (508 B). The harness function `hub::new_hub` (rustc 1.95.0, ThinLTO, jemalloc, linked with `--emit-relocs`) is 508 B.
  **442/508 B are raw-equal**, and every differing byte lies inside the 21 linker-emitted `.rela.text` fields. `byte_progress.compare` reports the window as relocation-qualified.
  These 21 fields are exactly the node's 21 external operand fields. There are 3 internal branches.
- Newly registered window `node115-storage-db-hub-dir-57c4420` in `research/byte-windows/fp-storage.json`. Source: `ours.bin` (bytes as the harness link produced them).
  Relocations: `records.json` `["relocations"]`. No node bytes are written into any credited file.
- No other FDE of the same size is masked-equal (`masked_equal_twins: []`). `tools/byte_window_overlaps.py` prints nothing.

## Observed (node bytes, see offline.log)

- It calls `core::fmt::write` (GOT `0x64df6f0` -> `0x1680500`) into a fresh String with the String `fmt::Write` vtable `0x64b0bb8`. On error it panics with the 55-B literal
  `a Display implementation returned an error unexpectedly` and Location `alloc/src/string.rs:2916:14`. This is the inlined `ToString::to_string` of a type whose `Display` impl writes one of two templates:
  - input `cap != i64::MIN` (`Some(root)`): template `0x43b857` = `c0 00` (`{}`), with arg `&&String` and fmt fn `0x1696d50`;
  - `None`: force STATIC_CONFIG (GOT `0x64e0918` -> `0x64f06c0`, Once at +0x50, force vtable `0x6408970`, Location `std/src/sync/once.rs:219:20`), template `0x443e39` =
    `c0 18 "/hyperliquid_data/db_hub" 00` with arg `&STATIC_CONFIG.cham_dir` (data +0x18) and fmt fn `0x1692890` (String Display).
- Then it builds `Map<array::IntoIter<u8, 2>, closure(&dir)>` on the stack (`[0, 1]`, alive `0..2`) and calls `0x5168300`. That is a 370-B out-of-line `BTreeMap::from_iter`, tagged `dependency:rust-alloc` in the RE-001 residual ledger.
  It collects 16-B items through `0x5b80150`, allocates a 0x70-B leaf, and so gives a map with 1-B keys and 8-B values.
- It returns `(input Option<String>, map)` (48 B, via sret) and frees the directory String with `sdallocx` (GOT `0x64df4a0` -> `0x635de30`). The unwind path drops the input and resumes through PLT `0x63f0a50`.

## Source shape (inferred; harness/hub/src/lib.rs)

```rust
impl fmt::Display for DbHubConfig {      // root: Option<String>
    fn fmt(&self, f) -> fmt::Result { match &self.root {
        Some(r) => write!(f, "{}", r),
        None => write!(f, "{}/hyperliquid_data/db_hub", STATIC_CONFIG.cham_dir),
    } }
}
fn new_hub(config: DbHubConfig) -> DbHub {
    let dir = config.to_string();
    let dbs = [DbKind::A, DbKind::B].into_iter().map(|k| (k, open_db(&dir, k))).collect();
    DbHub { config, dbs }
}
```

`DbKind`, `Db` and `open_db` are stand-ins. Only the key width (u8, two variants 0 and 1) and the value width (8 B) are recovered. The names are not recovered.
`STATIC_CONFIG` comes from a stand-in `gc` crate (types copied from the freeze-abci-height packet) in its own crate, as in the node.

## Negative results (variants.py, logged)

| variant | size | instructions matched |
|---|---|---|
| committed | 508/508 | 111/111 |
| `#[inline(never)]` private collect wrapper | 508/508 | 111/111 |
| same wrapper but `pub` (called through the GOT) | 509/508 | 111/111 |
| STATIC_CONFIG in the same crate as the consumer | 493/508 | 107/111 (unwind drop folds to `cap <= 0`; node tests MIN and 0 separately) |
| `format!("{}", config)` instead of `to_string()` | 270/508 | 38/111 |

A scratch single-object `rustc --emit=obj` build inlined `BTreeMap::from_iter` (2744 B). That build is not logged here.

## Ownership

- **Inference**: storage. The function builds the `db_hub` database directory (`db/*` is the storage scope). Its fmt-Argument functions `0x1692890` and `0x1696d50` are already registered under storage (`node115-sysroot-storage-shard-*`).
  It uses the per-CGU force vtable `0x6408970`, which is not the constants-CGU copy `0x6411220`. So it is **not** credited to constants.
- **Unknown**: the crate and type names, the map key and value types, and the closure body (inside the dependency instance `0x5b80150`).

## Reproduce

```
python3 research/work-items/RE-015-node115-db-hub-dir/verify.py --check   (no compiler needed)
python3 research/work-items/RE-015-node115-db-hub-dir/verify.py --build   (cargo +1.95.0, offline vendored registry)
python3 research/work-items/RE-015-node115-db-hub-dir/variants.py
python3 -m unittest tests.test_storage_db_hub_dir_115
```
