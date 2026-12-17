# RE-008 node 115: three global L1Map::entry instances and four callees (users outside the l1map module)

Status: **seven functions matched, relocation-qualified.** One rustc 1.95.0 build of `candidate.rs` (with the upstream
rlib `bridge.rs`) reproduces three complete global `L1Map<K, V>::entry` FDEs and four complete std callees outside
their relocation fields, with byte-equal LSDAs where the target has one. `candidate.rs` compiles
the foundation [`src/node115-base/src/l1_map.rs`](../../../src/node115-base/src/l1_map.rs) unchanged through
`#[path]` and calls `entry` from the crate root, so `entry` is a global symbol. This complements the internal-entry
packets [RE-008-node115-lifecycle-l1map-entry](../RE-008-node115-lifecycle-l1map-entry/README.md) and
[RE-008-node115-l1map-entry-layouts](../RE-008-node115-l1map-entry-layouts/README.md): #115 contains both forms.
These windows count for the foundation component. This packet does not close a gate.

## Observations (asserted by verify.py; numbers in [verify-output.json](verify-output.json) and [offline.log](offline.log))

| FDE | Bytes | Matched as (layout stand-in) | Reloc fields | LSDA |
| --- | ---: | --- | ---: | --- |
| `0x2db54f0..0x2db5944` | 1108 | `L1Map<([u8; 20], u64), [u64; 4]>::entry` | 9 | 36 B equal |
| `0x3cc7880..0x3cc7c3f` | 959 | `L1Map<u32, u8>::entry` | 8 | 36 B equal |
| `0x3cd25c0..0x3cd29a3` | 995 | `L1Map<u64, [u64; 8]>::entry` | 8 | 36 B equal |
| `0x2376cb0..0x2376f81` | 721 | `Vec<(([u8; 20], u64), [u64; 4])>::from_iter` called by `0x2db54f0` | 14 | 64 B equal |
| `0x24c9aa0..0x24c9d61` | 705 | `VecDeque<(([u8; 20], u64), [u64; 4])>::binary_search_by` called by `0x2db54f0` | 5 | none |
| `0x23a99d0..0x23a9b73` | 419 | `BTreeMap<([u8; 20], u64), [u64; 4]>::from_iter(VecDeque)` called by `0x2db54f0` | 9 | 28 B equal |
| `0x4553c50..0x4553d5e` | 270 | `VecDeque<(u32, u8)>::binary_search_by` called by `0x3cc7880` | 0 | none |

* Total 5,177 bytes, 0 differences outside relocation fields (`0x4553c50` has no relocations and is raw-equal). No
  other evidence registered these starts. The callee rows are reached through the resolved relocations of the
  matched entry bodies. `0x23a99d0` calls `driftsort_main` through a GOT slot whose RELATIVE target is checked.
* All source symbols are global (`T`). Every relocation resolves consistently: Rust callees to FDE starts, imports to
  their GOT slots (`_rjem_sdallocx` RELATIVE to a registered window, `memcmp` GLOB_DAT) and the `_Unwind_Resume` PLT
  stub. The log lists each destination and the windows registered there at the recorded run.
* Negative control `control-internal.rs` (the same users inside a verbatim copy of `l1_map.rs`, so `entry` is local
  `t`): 1105, 953 and 985 bytes against targets of 1108, 959 and 995. The difference is the internal/global form.

## Inferences

* The layouts are stand-ins from a sweep (prose-only exploration, scratch builds not recorded). Types of the same size,
  alignment, ordering and drop behaviour compile identically. For `0x2db54f0` a 32-byte `[u8; 32]` value gave the
  same `entry` as `[u64; 4]`. For `0x3cc7880`, `u8` and `bool` gave the same `entry`. The node type names are unknown.
* The foundation [map lookup packet](../RE-001-node115-foundation-map-lookup/README.md) matched its entries with method
  pointers, which also keeps `entry` global. Its `u64 -> [u64; 4]` instance `0x3ccb380` differs from `0x3cd25c0`
  only in the row stride and node offsets (prose-only comparison of the two disassemblies).
* Exploration (prose only): a global-mode sweep of 13 key types and 45 value types matched these three of 178
  unregistered entry-pattern functions.

## Not established

* The node source types and owners of these maps. The other callees in offline.log are not matched here. With this
  build, `0x38921e0` and `0x388e7c0` (`BTreeMap::from_iter` of `0x3cc7880` and `0x3cd25c0`) and `0x3db0ea0` (721
  against 753 bytes) differ (prose only, not recorded).
* The original build flags. `candidate.rs` is built as a cdylib with ThinLTO and 16 codegen units.

## Reproduction

```sh
python3 -B research/work-items/RE-008-node115-l1map-entry-global-layouts/verify.py
(cd research/work-items/RE-008-node115-l1map-entry-global-layouts && sha256sum -c MANIFEST.sha256)
```

Requires rustc 1.95.0, binutils and the pinned 115 artifact. No captured binary is executed. `--write`
regenerates the `source-*.hex` files and `records.json`; without it the script asserts they are current.
