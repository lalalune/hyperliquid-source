# RE-008 node 115: twenty-six global L1Map::entry instances and fourteen callees (users outside the l1map module)

Status: **forty-six functions matched, relocation-qualified.** One rustc 1.95.0 build of `candidate.rs` (with the upstream
rlib `bridge.rs`) reproduces twenty-six complete global `L1Map<K, V>::entry` FDEs and fourteen complete std callees outside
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
| `0x3cc7880..0x3cc7c3f` | 959 | `L1Map<u32, E3>::entry` (`E3` a fieldless 3-variant enum) | 8 | 36 B equal |
| `0x3cd25c0..0x3cd29a3` | 995 | `L1Map<u64, W>::entry` (`W(Option<u32>, [u64; 7])`, 64 B) | 8 | 36 B equal |
| `0x2db1860..0x2db1ca6` | 1094 | `L1Map<u64, N72>::entry` | 13 | 60 B equal |
| `0x2db8200..0x2db8646` | 1094 | `L1Map<u64, N72>::entry` | 13 | 60 B equal |
| `0x4dc4c70..0x4dc50b6` | 1094 | `L1Map<u64, N72>::entry` | 13 | 60 B equal |
| `0x4dc8170..0x4dc85b6` | 1094 | `L1Map<u64, N72>::entry` | 13 | 60 B equal |
| `0x2db48c0..0x2db4d06` | 1094 | `L1Map<u64, N88>::entry` | 13 | 60 B equal |
| `0x3ccef30..0x3ccf376` | 1094 | `L1Map<u64, N40>::entry` | 13 | 60 B equal |
| `0x3cd0950..0x3cd0d96` | 1094 | `L1Map<u64, N40>::entry` | 13 | 60 B equal |
| `0x2db3010..0x2db34b8` | 1192 | `L1Map<[u8; 20], L1Map<u64, (String, [u64; 8])>>::entry` | 14 | 64 B equal |
| `0x3cc73d0..0x3cc7878` | 1192 | `L1Map<[u8; 20], L1Map<u64, (String, [u64; 8])>>::entry` | 14 | 64 B equal |
| `0x4dcd720..0x4dcdbc8` | 1192 | `L1Map<[u8; 20], L1Map<u64, (String, [u64; 8])>>::entry` | 14 | 64 B equal |
| `0x3cd2dd0..0x3cd3192` | 962 | `L1Map<NonZeroI32, [u64; 2]>::entry` | 8 | 36 B equal |
| `0x3cd6230..0x3cd65f2` | 962 | `L1Map<NonZeroI32, [u64; 2]>::entry` | 8 | 36 B equal |
| `0x2dbbe70..0x2dbc232` | 962 | `L1Map<NonZeroI32, u64>::entry` | 8 | 36 B equal |
| `0x4dc7560..0x4dc7922` | 962 | `L1Map<NonZeroI32, u64>::entry` | 8 | 36 B equal |
| `0x2db8950..0x2db8cd8` | 904 | `L1Map<[u8; 20], SS17>::entry` | 11 | 40 B equal |
| `0x4dcb8b0..0x4dcbc38` | 904 | `L1Map<[u8; 20], SS17>::entry` | 11 | 40 B equal |
| `0x4dcb0d0..0x4dcb458` | 904 | `L1Map<[u8; 20], SS16>::entry` | 11 | 40 B equal |
| `0x2db8650..0x2db8943` | 755 | `L1Map<u64, SSOV2>::entry` | 10 | 40 B equal |
| `0x4dcab10..0x4dcae03` | 755 | `L1Map<u64, SSOV2>::entry` | 10 | 40 B equal |
| `0x4dc6230..0x4dc6523` | 755 | `L1Map<u64, LB>::entry` | 10 | 40 B equal |
| `0x2dbc240..0x2dbc536` | 758 | `L1Map<u64, MM>::entry` | 10 | 40 B equal |
| `0x3cce350..0x3cce6d9` | 905 | `L1Map<[u8; 20], M2>::entry` | 11 | 40 B equal |
| `0x2db50f0..0x2db54eb` | 1019 | `L1Map<(IpAddr, u16), u64>::entry` | 9 | 36 B equal |
| `0x4dccf20..0x4dcd300` | 992 | `L1Map<Ipv4Addr, [u64; 2]>::entry` (callees `0x57fafd0`, `0x5155ec0`, `0x5b99ef0`, `0x51e8720` are registered by other packets) | 8 | 36 B equal |
| `0x2376cb0..0x2376f81` | 721 | `Vec<(([u8; 20], u64), [u64; 4])>::from_iter` called by `0x2db54f0` | 14 | 64 B equal |
| `0x24c9aa0..0x24c9d61` | 705 | `VecDeque<(([u8; 20], u64), [u64; 4])>::binary_search_by` called by `0x2db54f0` | 5 | none |
| `0x23a99d0..0x23a9b73` | 419 | `BTreeMap<([u8; 20], u64), [u64; 4]>::from_iter(VecDeque)` called by `0x2db54f0` | 9 | 28 B equal |
| `0x4553c50..0x4553d5e` | 270 | `VecDeque<(u32, E3)>::binary_search_by` called by `0x3cc7880` | 0 | none |
| `0x38921e0..0x3892363` | 387 | `BTreeMap<u32, E3>::from_iter(VecDeque)` called by `0x3cc7880` | 9 | 28 B equal |
| `0x388e7c0..0x388e968` | 424 | `BTreeMap<u64, W>::from_iter(VecDeque)` called by `0x3cd25c0` | 9 | 28 B equal |
| `0x3db0ea0..0x3db1191` | 753 | `Vec<(u64, W)>::from_iter` called by `0x3cd25c0` | 14 | 64 B equal |
| `0x4551c20..0x4551d60` | 320 | `VecDeque<(NonZeroI32, [u64; 2])>::binary_search_by` called by `0x3cd2dd0` and `0x3cd6230` | 0 | none |
| `0x387df20..0x387e0bd` | 413 | `BTreeMap<NonZeroI32, [u64; 2]>::from_iter(VecDeque)` called by `0x3cd2dd0` | 9 | 28 B equal |
| `0x3880090..0x388022d` | 413 | `BTreeMap<NonZeroI32, [u64; 2]>::from_iter(VecDeque)` called by `0x3cd6230` | 9 | 28 B equal |
| `0x24c7e50..0x24c7f95` | 325 | `VecDeque<(NonZeroI32, u64)>::binary_search_by` called by `0x2dbbe70` | 0 | none |
| `0x57f5390..0x57f54d5` | 325 | `VecDeque<(NonZeroI32, u64)>::binary_search_by` called by `0x4dc7560` | 0 | none |
| `0x23ac100..0x23ac28d` | 397 | `BTreeMap<NonZeroI32, u64>::from_iter(VecDeque)` called by `0x2dbbe70` | 9 | 28 B equal |
| `0x5160660..0x51607ed` | 397 | `BTreeMap<NonZeroI32, u64>::from_iter(VecDeque)` called by `0x4dc7560` | 9 | 28 B equal |
| `0x2360440..0x23606f1` | 689 | `Vec<((IpAddr, u16), u64)>::from_iter` called by `0x2db50f0` | 14 | 64 B equal |
| `0x24c9eb0..0x24ca030` | 384 | `VecDeque<((IpAddr, u16), u64)>::binary_search_by` called by `0x2db50f0` | 2 | none |
| `0x1d662d0..0x1d665bb` | 747 | btree `search_tree` for `(IpAddr, u16)` keys called by `0x2db50f0` | 0 | none |
| `0x23ad430..0x23ad5bf` | 399 | `BTreeMap<(IpAddr, u16), u64>::from_iter(VecDeque)` called by `0x2db50f0` | 9 | 32 B equal |
| `0x24b7100..0x24b7471` | 881 | `[((IpAddr, u16), u64)]::binary_search_by` (core) called by `0x24c9eb0` | 0 | none |

* Total 36,164 bytes, 0 differences outside relocation fields (`0x4553c50` and `0x24b7100` have no relocations and are raw-equal). No
  other evidence registered these starts. The callee rows are reached through the resolved relocations of the
  matched entry bodies. The `BTreeMap::from_iter` callees call `driftsort_main` through a GOT slot whose RELATIVE target is checked; `bridge.rs` defines `W` and `E3` and instantiates the same `from_iter` upstream (also for `(IpAddr, u16) -> u64`: without `up_ipp` the `0x23ad430` callee builds 415 B, scratch run not recorded) so the downstream build takes that GOT form.
* All source symbols are global (`T`). Every relocation resolves consistently: Rust callees to FDE starts, imports to
  their GOT slots (`_rjem_sdallocx` RELATIVE to a registered window, `memcmp` GLOB_DAT) and the `_Unwind_Resume` PLT
  stub. The log lists each destination and the windows registered there at the recorded run.
* Negative control `control-internal.rs` (the same users inside a verbatim copy of `l1_map.rs`, so `entry` is local
  `t`): 1105, 953 and 985 bytes against targets of 1108, 959 and 995 (for `SSOV2` and `LB`: 752 against 755; for `MM`: 755 against 758; for `M2`: 889 against 905). The difference is the internal/global form.

## Ipv4Addr key, 16-byte value (0x4dccf20, issue #3928)

* Observed: the entry calls the registered VecDeque search `0x57fafd0` (gossip packet: IPv4 keys compared byte-swapped)
  and `dying_next` `0x51e8720`, whose leaf node has `len` at 0xe6 and edges at 0xe8 (eleven 4-byte keys and eleven
  16-byte values); its row buffer is freed as `24 * capacity` bytes. offline.log records the objdump lines.
* Inferred: `Ipv4Addr` and `[u64; 2]` are layout stand-ins; the value type is unknown (16 bytes, align 8). The internal
  form of the same layout builds to 1018 bytes (negative control in offline.log); the global form recorded here matches.

## Inferences

* The layouts are stand-ins. `W` and `E3` come from the callee bodies, not from names: `0x388e7c0` stores the
  Peekable empty marker as `mov dword [rsp+0x48], 3` (a 4-byte two-valued niche at the value start, as in `Option<u32>`),
  and `0x38921e0` stores `mov byte [rsp+0x34], 4` (a one-byte value with three valid values). With `u8`/`[u64; 8]` these
  callees differ (201, 169 and 363 bytes); with `bool` for `E3`, `0x38921e0` builds to 386 of 387 bytes (41 differences); with `W`
  defined downstream, `0x388e7c0` keeps a direct `driftsort_main` call (423 of 424 bytes). All from `explore.py` (offline.log,
  exploration section).
* `N72`, `N88` and `N40` are `(L1Map<u64, (String, [u64; 8])>, [u64; 5] / [u64; 7] / u64)`. The 1094-byte cluster has row
  strides 80, 96 and 48 (leaf `len` at 0x37a, 0x42a, 0x21a) and `u64` keys (unsigned compare). Its out-of-line slice drop
  (for `0x2db1860`: `0x24b2000`) drops a value that starts with a cap-niched enum: a Vec/VecDeque of 96-byte rows whose own
  drop is out of line, or a BTreeMap when the cap is 0x8000000000000000, the `L1Map` representation. The inner row type is a stand-in.
  These layout facts are read from the target disassembly (prose only, not asserted by verify.py).
* The three 1192-byte entries take a `[u8; 20]` key and a bare nested `L1Map` value (32 bytes) whose rows have drop glue;
  the three bodies are identical outside call displacements (prose-only comparison).
* The four 962-byte entries compare a signed 32-bit key. Their `BTreeMap::from_iter` callees store the Peekable empty
  marker as 0, which needs a single-niche field in the row: `NonZeroI32` as key and a `NonZeroU64` value field give the same
  entries and callees (scratch builds, not recorded), so which field carries the niche is not established.
* A callee may be reached from any target of its layout; verify.py asserts that the relocation of the named entry resolves to it.
* `SS17`/`SS16` are `(String, String, [u64; 17 or 16])` (184 and 176 bytes; rows 208 and 200, keys after the values at
  0x7f0 and 0x798, read from the target disassembly). Their callees (Vec/BTreeMap `from_iter`, `BTreeMap` and `VecDeque`
  drops) do not match with these stand-ins (scratch probe, not recorded) and are not registered here.
* `SSOV2` is `(String, String, Option<String>, Vec<String>, [u64; 2])` (112 bytes; rows 120). Read from the target
  disassembly: `0x24ca3d0` (binary search called by `0x2db8650`) steps rows by 0x78 and compares an unsigned `u64` key
  at row offset 0; the value drop `0x2437680` (reached from the BTreeMap drop `0x2477d80`, value stride 0x70) frees
  strings at +0x0 and +0x18, then a cap-niched `Option<String>` at +0x48, then a `Vec` of 24-byte rows at +0x30 whose
  element strings are freed. rustc 1.95.0 lays the stand-in out at offsets 0, 24, 72, 48, 96 (`offset_of!`, layout_probe.rs,
  offline.log), which reproduces both the offsets and that drop order. `0x4dcab10` has a drop of the same shape (`0x51c2f60`).
  The callees of both matched entries are not matched here.
* `LB` is `(L1Map<u64, [u64; 3]>, BTreeMap<u64, u64>)` (56 bytes; rows 64) for `0x4dc6230`. Read from the target
  disassembly: its binary search `0x57fb600` steps rows by 64 (`shl 6`) with an unsigned `u64` key at offset 0; the value
  drop `0x51c68d0` (value stride 0x38 in the BTreeMap drop `0x524ad30`) frees a cap-niched map at +0x0 whose vector rows
  are 32 bytes without drop glue (`shl rsi, 5`; otherwise a BTreeMap walked by `dying_next` with no element drops),
  then walks a plain BTreeMap at +0x20. Inner key/value types are stand-ins: `BTreeSet<u64>` or
  `BTreeMap<[u8; 20], u64>` in the second field give the same entry (scratch sweep, not recorded). Callees not matched.
* `MM` is `(L1Map<u64, u64>, L1Map<u64, [u64; 4]>, [u64; 12])` (160 bytes; rows 168) for `0x2dbc240`. Read from the
  target disassembly: binary search `0x24c9760` steps rows by 0xa8 with an unsigned `u64` key at offset 0; the row drop
  `0x24b5e20` (called by the VecDeque drop `0x2501550`) frees a cap-niched map with 16-byte plain rows at row +0x8
  (`shl rsi, 4`) and one with 40-byte plain rows at row +0x28 (`cap * 40`); the other 96 bytes have no drop glue. Inner
  key/value types are stand-ins. `0x4dc31d0` (953 B) has the same row shape but a different body (it calls a 1908-byte
  drop twice); `MM` builds 758 bytes there and it is not matched. Callees not matched.
* `M2` is `(M1, L1Map<u64, [u64; 2]>, [u64; 6])` with `M1 = (L1Map<u64, [u64; 8]>, u64)` (120 bytes; rows 144) for
  `0x3cce350`. Read from the target disassembly: binary search `0x4555710` steps rows by 144 and compares 20 bytes with
  `memcmp` at row offset 0; the row drop `0x4536260` (called by the VecDeque drop `0x458fa40`) frees a cap-niched map
  with 72-byte plain rows at row +0x18 and one with 24-byte plain rows at row +0x40. rustc 1.95.0 places the key at 0
  and the value at 24, and `M2` fields at 0 (map), 32 (`u64`), 40 (map) and 72 (`offset_of!`, layout_probe.rs, offline.log), the
  target's offsets; a flat struct with the `u64` between the two maps is reordered by rustc to 0/64/32/72, so the
  nesting is the smallest stand-in found with the target offsets. The entry body is the same for both (scratch sweep).
  Inner key/value types are stand-ins. Callees not matched.
* `(IpAddr, u16) -> u64` for `0x2db50f0`. Read from the target disassembly of its `search_tree` callee `0x1d662d0`:
  leaf keys start at node +0x60 with a 20-byte stride (values first, so 8-byte values) and the length is at +0x13e; a key
  compares its tag byte at +0 first, for tag 1 sixteen bytes at +1 in big-endian 16-bit steps (bytewise order), then a
  native `u16` at +0x12. That is the derived order of `(std::net::IpAddr, u16)` (tag 0 `V4`, tag 1 `V6` octets, then the
  port). The entry copies the 20-byte key with a 16-byte move from +1 and a 4-byte move from +0x10 and uses tag value 2
  as the `Option` niche. The value is `u64` here; `i64` builds the same bytes (scratch sweep, not recorded), so its signedness is
  not fixed. The four `alloc` callees are registered with the `rust-alloc` dependency tag and the second-level `core::slice::binary_search_by` callee `0x24b7100` (reached through `0x24c9eb0`; `verify.py` follows it as a callee of a callee) with `rust-core`. The binary_search_by and
  search_tree callees are also called from `0x2af9755`..`0x2af9efc` (not analysed). The entry is reached from `0x29f7422`
  and `0x29f7912`; the owning component is not established (a socket-address keyed map).
* Earlier layouts came from a sweep (prose-only exploration, scratch builds not recorded). Types of the same size,
  alignment, ordering and drop behaviour compile identically. For `0x2db54f0` a 32-byte `[u8; 32]` value gave the
  same `entry` as `[u64; 4]`. For `0x3cc7880`, `u8`, `bool` and `E3` give the same `entry`. The node type names are unknown.
* The foundation [map lookup packet](../RE-001-node115-foundation-map-lookup/README.md) matched its entries with method
  pointers, which also keeps `entry` global. Its `u64 -> [u64; 4]` instance `0x3ccb380` differs from `0x3cd25c0`
  only in the row stride and node offsets (prose-only comparison of the two disassemblies).
* Exploration (prose only): a global-mode sweep of 13 key types and 45 value types matched these three of 178
  unregistered entry-pattern functions.

## Not established

* The node source types and owners of these maps (`W` and `E3` fix only size, niche and drop shape). The other
  callees listed in offline.log that carry no registered window are not matched here.
* The original build flags. `candidate.rs` is built as a cdylib with ThinLTO and 16 codegen units.

## Reproduction

```sh
python3 -B research/work-items/RE-008-node115-l1map-entry-global-layouts/verify.py
python3 -B research/work-items/RE-008-node115-l1map-entry-global-layouts/explore.py   # report-only negative builds
rustc +1.95.0 -O research/work-items/RE-008-node115-l1map-entry-global-layouts/layout_probe.rs -o /tmp/probe && /tmp/probe   # stand-in offsets
(cd research/work-items/RE-008-node115-l1map-entry-global-layouts && sha256sum -c MANIFEST.sha256)
```

Requires rustc 1.95.0, binutils and the pinned 115 artifact. No captured binary is executed. `--write`
regenerates the `source-*.hex` files and `records.json`; without it the script asserts they are current.
Relocation symbol labels in `records.json` and `verify-output.json` omit the ThinLTO `.llvm.<hash>` suffix,
which differed between build hosts with identical inputs (offline.log, review-fix section).
