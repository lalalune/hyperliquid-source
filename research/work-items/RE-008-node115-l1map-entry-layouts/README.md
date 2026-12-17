# RE-008 node 115: nine L1Map::entry instances and three callees from layout sweeps

Status: **twelve functions matched, relocation-qualified.** One rustc 1.95.0 build of `candidate.rs` (with the upstream
rlib `bridge.rs`) reproduces nine complete `L1Map<K, V>::entry` FDEs (seven layouts) and three complete std callees
of the String-key instance, outside
their relocation fields, with byte-equal LSDAs where the target has one. The `L1Map` source is
[`src/node115-base/src/l1_map.rs`](../../../src/node115-base/src/l1_map.rs) **verbatim**. verify.py asserts that
`l1map.rs` starts with that file. Appended users (three per layout, same module) make rustc internalize each
`entry`, the condition that the [lifecycle entry packet](../RE-008-node115-lifecycle-l1map-entry/README.md)
established with a negative control. These windows count for the foundation component, and four of the
entries lie in the staking-cluster address range `0x3cc..0x3cd`. This packet does not close a gate.

## Observations (asserted by verify.py; numbers in [verify-output.json](verify-output.json) and [offline.log](offline.log))

| FDE | Bytes | Matched as (layout stand-in) | Reloc fields | LSDA |
| --- | ---: | --- | ---: | --- |
| `0x2db7040..0x2db7419` | 985 | `L1Map<u64, u64>::entry` | 8 | 36 B equal |
| `0x2db7420..0x2db77f9` | 985 | `L1Map<u64, u64>::entry` (same compiled body) | 8 | 36 B equal |
| `0x2dbab40..0x2dbaf8f` | 1103 | `L1Map<[u8; 20], u64>::entry` | 9 | 36 B equal |
| `0x3cd0030..0x3cd047f` | 1103 | `L1Map<[u8; 20], u64>::entry` (same compiled body) | 9 | 36 B equal |
| `0x3cc9c90..0x3cca3a2` | 1810 | `L1Map<String, [u8; 20]>::entry` | 17 | 64 B equal |
| `0x3ccabb0..0x3ccaf89` | 985 | `L1Map<u64, [u64; 3]>::entry` | 8 | 36 B equal |
| `0x3cd7aa0..0x3cd7e79` | 985 | `L1Map<u64, [u64; 6]>::entry` | 8 | 36 B equal |
| `0x2db2090..0x2db23e4` | 852 | `L1Map<[u8; 32], (String, String, String)>::entry` | 11 | 40 B equal |
| `0x3ccb770..0x3ccbba4` | 1076 | `L1Map<[u8; 20], M80>::entry`, `M80 = (L1Map<u64, [u64; 11]>, [u64; 6])` | 11 | 40 B equal |
| `0x3dd33c0..0x3dd3672` | 690 | `Vec<(String, [u8; 20])>::from_iter` called by `0x3cc9c90` | 16 | 76 B equal |
| `0x4556ea0..0x4557162` | 706 | `VecDeque<(String, [u8; 20])>::binary_search_by` called by `0x3cc9c90` | 5 | none in target or source |
| `0x38825b0..0x3882740` | 400 | `BTreeMap<String, [u8; 20]>::from_iter(VecDeque)` called by `0x3cc9c90` | 9 | 28 B equal |

* Total 11,680 bytes, 0 differences outside relocation fields in every row. None of the twelve starts had a
  registered window before this packet (verify.py asserts that no other evidence registers them).
* Every relocation resolves consistently within its body. Rust callees go to FDE starts. Imports go to the
  `_Unwind_Resume` PLT stub and to GOT slots: `memcmp` (GLOB_DAT), and `_rjem_sdallocx`, `_rjem_malloc`, `handle_error`
  `panic_in_cleanup` and `handle_alloc_error`, whose RELATIVE targets are registered windows. The GOT call of
  `0x38825b0` to `driftsort_main` (slot `0x64e9098`) resolves through its RELATIVE target `0x36e7860`, which is a
  registered window. The callee rows are reached through the
  resolved relocations of the matched `0x3cc9c90` body.
* For each relocation the log lists the destination and whether a window is registered there. All Rust callees of the
  six fixed-size entries are registered. `0x2db2090` calls `0x235c990`, `0x23ab0b0`, `0x246df60` and `0x24fb630`,
  which this packet does not match. offline.log shows which windows were registered at the recorded run. The
  registration state is reported only; it is not part of records.json, because other packets keep registering. The `0x3cc9c90` callees `0x3dd33c0`, `0x4556ea0` and `0x38825b0` are matched
  here. `0x38825b0` itself calls `0x3dc7ab0`, which is not registered.
* All entry symbols are local (`t`) in the build. The three callees are global (`T`).

## Inferences

* `0x3ccb770` (row stride 104 = 20 + 4 + 80, leaf `len` at 0x456, keys after the values at 0x378; read from the target
  disassembly, prose only) frees its value rows without a per-row drop call, but a plain 80-byte value (`[u64; 10]`)
  compiles to a different, 1103-byte body (scratch build, not recorded); `M80`, an 80-byte value that starts with a nested map of
  plain rows, reproduces it.
* Each layout is a stand-in chosen by a layout sweep (prose-only exploration, scratch builds not recorded). Other
  key/value types with the same size, alignment, ordering and drop behaviour would compile identically. Pairs that
  differ only in value type gave the same code, for example `u64` and `Option<u32>` for `0x2db7040`. For `0x2db2090`,
  any 72-byte, 8-aligned value that needs drop gave the same `entry`; `(String, String, String)`,
  `(BTreeSet<u64>, [u64; 6])` and `(BTreeMap<u64, u64>, [u64; 6])` all matched. Its four unregistered callees
  depend on the real value type: with `(String, String, String)` none matches (not recorded). The node type
  names are unknown.
* The two pairs of identical bodies (`0x2db7040`/`0x2db7420`, `0x2dbab40`/`0x3cd0030`) are separate instantiations
  whose relocations resolve to different callees.
* Exploration (prose only): the sweep built 132 and then 336 layouts (Copy and Clone values, integer, byte-array and
  `String` keys) and matched these seven of the 186 unregistered functions that have the entry prologue pattern. The
  others need other layouts. Further sweeps (492 more layouts, then 108 value shapes with a 32-byte key) matched
  nothing more. A 6-byte near miss for `0x2db2090` (row stride 56 against 104, leaf `len` offset +528 = 11 * 48)
  pointed to the 72-byte value. Without `bridge.rs`, `0x38825b0` builds to 399 bytes against 400 (not recorded). With it, the
  downstream crate calls the upstream `driftsort_main` through the GOT, the same mechanism as
  [0x387d5c0](../RE-008-node115-lifecycle-btreemap-from-vecdeque/README.md). `0x3dc7ab0` builds to 784 bytes
  against 1111 (not recorded).

## Not established

* The node source types and the callers that own these maps.
* Whether the remaining 179 entry-pattern functions are `L1Map::entry` instances.
* The original build flags. `candidate.rs` is built as a cdylib with ThinLTO and 16 codegen units.

## Reproduction

```sh
python3 -B research/work-items/RE-008-node115-l1map-entry-layouts/verify.py
(cd research/work-items/RE-008-node115-l1map-entry-layouts && sha256sum -c MANIFEST.sha256)
```

Requires rustc 1.95.0, binutils and the pinned 115 artifact. No captured binary is executed. `--write`
regenerates the `source-*.hex` files and `records.json`; without it the script asserts they are current.
