# RE-008 node 115: twenty-seven L1Map::entry instances and four callees from layout sweeps

Status: **thirty-one functions matched, relocation-qualified.** One rustc 1.95.0 build of `candidate.rs` (with the upstream
rlib `bridge.rs`) reproduces twenty-seven complete `L1Map<K, V>::entry` FDEs (seventeen layouts) and four complete std callees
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
| `0x3cccb60..0x3ccce54` | 756 | `L1Map<u64, (BTreeSet<u64>, [u64; 8])>::entry` (88-byte value with drop) | 10 | 40 B equal |
| `0x2db1cb0..0x2db2088` | 984 | `L1Map<[u8; 20], L1Map<[u8; 32], [u64; 8]>>::entry` (32-byte nested-map value, see below) | 14 | 64 B equal |
| `0x2db23f0..0x2db27c8` | 984 | same compiled body | 14 | 64 B equal |
| `0x2db38b0..0x2db3c88` | 984 | same compiled body | 14 | 64 B equal |
| `0x2db9660..0x2db9a38` | 984 | same compiled body | 14 | 64 B equal |
| `0x2dba200..0x2dba5d8` | 984 | same compiled body | 14 | 64 B equal |
| `0x3cd5840..0x3cd5c18` | 984 | same compiled body | 14 | 64 B equal |
| `0x3cc8af0..0x3cc8ea9` | 953 | `L1Map<[u8; 32], (L1Map<u64, [u64; 3]>, [u64; 5])>::entry`, global instance (see below) | 14 | 64 B equal |
| `0x2db1040..0x2db140a` | 970 | `L1Map<NonZeroI64, R128>::entry`, global instance (see below) | 14 | 64 B equal |
| `0x2db9e30..0x2dba1fa` | 970 | same compiled body | 14 | 64 B equal |
| `0x4dc42f0..0x4dc46ba` | 970 | same compiled body | 14 | 64 B equal |
| `0x4dc52b0..0x4dc567a` | 970 | same compiled body | 14 | 64 B equal |
| `0x4dc31d0..0x4dc3589` | 953 | `L1Map<u64, (L1Map<u64, [u32; 2]>, [u64; 16])>::entry`, global instance (see below) | 10 | 40 B equal |
| `0x4dc2420..0x4dc29c8` | 1448 | `L1Map<i32, Vec<[u64; 2]>>::entry`, global instance (see below) | 14 | 56 B equal |
| `0x2db7800..0x2db7dad` | 1453 | `L1Map<u64, S128>::entry`, global instance (see below) | 14 | 56 B equal |
| `0x3cd39b0..0x3cd3dcf` | 1055 | `L1Map<[u8; 16], u64>::entry` (ka16_v64; its callees `0x3dadf60`, `0x390cf80`, `0x4553d60` and `0x387c220` are registered by other packets) | 8 | 36 B equal |
| `0x3cd5240..0x3cd5832` | 1522 | `L1Map<[u8; 20], V104>::entry`, global instance (see below) | 15 | 56 B equal |
| `0x2db6ba0..0x2db703f` | 1183 | `L1Map<([u8; 32], u64, u64), (L1Map<u64, [u64; 11]>, [u64; 4])>`, global instance (see below) | 11 | 40 B equal |
| `0x3dd33c0..0x3dd3672` | 690 | `Vec<(String, [u8; 20])>::from_iter` called by `0x3cc9c90` | 16 | 76 B equal |
| `0x4556ea0..0x4557162` | 706 | `VecDeque<(String, [u8; 20])>::binary_search_by` called by `0x3cc9c90` | 5 | none in target or source |
| `0x38825b0..0x3882740` | 400 | `BTreeMap<String, [u8; 20]>::from_iter(VecDeque)` called by `0x3cc9c90` | 9 | 28 B equal |
| `0x392fcf0..0x392fdbb` | 203 | `<BTreeMap<u64, (BTreeSet<u64>, [u64; 8])> as Drop>::drop` called by `0x3cccb60` | 6 | 40 B equal |

* Total 30,990 bytes, 0 differences outside relocation fields in every row. None of the thirty-one starts had a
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
* All entry symbols are local (`t`) in the build, except `ka32_vm72`, `knz_vr128`, `k64_vm160`, `ki32_vv16`, `k64_vs128`, `ka20_vv104` and `kt48_vm64` (`T`, see below). The three callees are global (`T`).

## Sweep driver and the 0x3cccb60 addition (review follow-up, issue #3906)

The earlier sweeps were described in prose only. [sweep.py](sweep.py) is now a committed driver and
[sweep.log](sweep.log) its raw output: a positive control (the six earlier layouts hit their eight targets),
an 8 x 23 key/value grid (184 layouts, no new hit), and a near miss: `L1Map<u64, (String, String, String)>::entry`
differs from `0x3cccb60` in 8 bytes, all in the row stride (`shl 4; lea [rax+rax*4]` = 80 against
`shl 5; lea [rax+rax*2]` = 96) and in leaf offsets (`len` at +0x37a against +0x42a). Both give an 88-byte value
with a u64 key. The 88-byte grid then hits `0x3cccb60` with three value shapes that need drop
(`(String, String, String, [u64; 2])`, `(BTreeSet<u64>, [u64; 8])`, `(String, String, [u64; 5])`), all one
compiled body; the node's value type is unknown. verify.py now asserts this layout too (756 bytes, LSDA equal).
The entry body is the same for all three value shapes; the callee `BTreeMap<u64, V>::drop` at `0x392fcf0` (203 B)
matches only when V's drop is out of line, as with `(BTreeSet<u64>, [u64; 8])` (also with `BTreeSet<[u8; 32]>`), so the
layout is built with that value. The three other callees (`0x3dcaa40` 768 B, `0x388a2d0` 431 B, `0x4590ef0` 262 B)
did not match in scratch builds with this and six other 88-byte values (not recorded), so the node value type
is not this stand-in. Its callers are `0x3bf93fd`, `0x3bfbf81` and `0x3bfc3a6`. The sweep log was recorded before `0x3ccb770` (the
M80 layout, added in parallel by the staking lane) was registered. The registry rows of this packet are
`component: foundation`; earlier commit titles that said `staking:` named the address cluster or lane, not the component.

## Nested-map value layout (issue #3906)

Observations (sweep.log, offline.log):

* The six 984-byte FDEs `0x2db1cb0`, `0x2db23f0`, `0x2db38b0`, `0x2db9660`, `0x2dba200` and `0x3cd5840` have the
  entry prologue. Each target frees its compact rows through a slice-drop callee with row stride 0x38 (`[u8; 20]`
  key, value at +0x18). For `0x2db1cb0` that callee is `0x24b16a0` (308 B). It reads the value as an `L1Map`
  (niche test on the first word). It frees a compact inner ring of 96-byte rows (`shl 5; lea [rcx+rcx*2]`) without
  a per-row drop, and it walks an inner tree with `dying_next` and no per-entry drop. The value is therefore a
  32-byte `L1Map` of plain 96-byte rows.
* `sweep.py nestbare` builds `L1Map<[u8; 20], L1Map<[u8; 32], [u64; 8]>>::entry` alone: 1076 bytes, no hit. The
  `nest` grid (8 keys x 5 inner 96-byte row splits) gives the same 1076-byte body for every inner split.
* `sweep.py nestctx` adds a second layout, `L1Map<[u8; 32], [u64; 8]>` used directly with `entry`. The nested-value
  entry then compiles to 984 bytes and hits all six FDEs outside relocation fields. `nestctx2` (the inner type
  used as another nested value instead) stays at 1076. In the 1076-byte form the tree drop is inlined and
  `<VecDeque as Drop>::drop` is called out of line. In the 984-byte form the tree drop is called and the ring drop is
  inlined as two slice-drop calls, which is what the six targets do.
* verify.py builds the same layout (`ka20_vmap`) with a `ka32_vq8` context user in `l1map.rs` and asserts all six
  bodies (0 non-relocation differences, 64-byte LSDA equal). The `entry` of the context user (997 B) matches nothing.
* The six bodies call different callee instances. Their callees have equal FDE sizes across the six (from_iter 610,
  tree drop 1065, ring search 455, tree from_iter 472, slice drop 308). The callee bodies differ from each other in
  11 to 140 bytes (prose summary of a scratch comparison, not recorded), so the six are separate instantiations of one layout.

Inferences: the inner row split (key/value sizes inside the 96-byte row) is not determined by the entry body. The
context result suggests the node also uses the inner map type directly, but the build does not prove that.
The registry labels say layout-equivalent and original node types unknown.

## Global 72-byte nested-map value (0x3cc8af0, issue #3906)

Observations (sweep.log, offline.log):

* `0x3cc8af0` (953 B) frees its compact rows through `0x452bde0`: row stride 0x68 (`[u8; 32]` key, 72-byte value),
  an `L1Map` at value offset 0 whose compact ring holds plain 32-byte rows (`shl 5`, no per-row drop), and no drop
  for the other 40 value bytes.
* `sweep.py n72bare` (that layout alone) builds 1030 bytes. `n72ctx` adds the inner map type as a direct `entry`
  user (`k64_vq3`, already a matched layout here): 953 bytes, 31 bytes from `0x3cc8af0`. Every difference is the
  register that holds the return pointer (`rsi` against `rax`), and the target ends with `mov rax, rbx`.
  `n72ctxfar` adds one user of the layout in another module, which keeps `entry` global (binding `T`). It then
  returns its sret pointer in `rax` and matches `0x3cc8af0` outside relocation fields. Four other 72-byte value
  shapes (other inner row splits, tail field types and field orders) gave the same 31-byte gap without that user (scratch builds, not recorded).
* verify.py builds this layout with the same far-module user in `l1map.rs` and asserts the body (0 non-relocation
  differences, 64-byte LSDA equal) and its global binding.

Inference: `0x3cc8af0` is a non-internalized instance (called from another codegen unit). The node types are unknown.
The staking lane matches other global entries in
[RE-008-node115-l1map-entry-global-layouts](../RE-008-node115-l1map-entry-global-layouts/README.md).

## Global NonZeroI64-key, 128-byte value (four FDEs, issue #3906)

Observations (sweep.log, offline.log):

* `0x2db1040`, `0x2db9e30`, `0x4dc42f0` and `0x4dc52b0` (970 B each) have 136-byte compact rows (`shl 7` plus
  `rax*8`; leaf `len` at 0x5e2 = 8 + 11 * 136 + 2), a `u64`-sized key compared signed (`setl`/`setg`), and a value
  whose drop (inside the out-of-line tree `IntoIter` drop `0x2480ed0` for `0x2db1040`) reads a nested `L1Map` at
  value offset 0x50 whose inner tree leaf `len` is at 0x112 (24-byte rows).
* Stand-in: key `NonZeroI64`, value `R128` = `repr(C)` (`[u64; 10]`, `L1Map<u64, [u64; 2]>`, `[u64; 2]`).
  `sweep.py nzbare` (internal) builds 967 bytes, no hit. `nzfar` (one user in another module, global entry) builds
  970 bytes and hits all four outside relocation fields. `nzi64far` (plain `i64` key, global) builds 957 bytes, no
  hit: the niche of the key changes the `Entry` layout. Scratch builds before these (not recorded) with `u64` keys
  and `[u64; 16]` values gave 985/995 bytes; with `u64` and `R128`, 954/957.
* verify.py asserts the four bodies (0 non-relocation differences, 64-byte LSDA equal) and the global binding.

Inferences: the key is a signed 64-bit type with a niche (a non-zero integer or a newtype of one). The node types
are unknown. `sweep.py kv` is frozen to its logged 8 x 23 lists, so the keys and values added for these runs do
not change it.

## Global u64-key, 160-byte nested-map value (0x4dc31d0, issue #3906)

Observations (sweep.log, offline.log, verify-output.json):

* `0x4dc31d0` (953 B) has 168-byte rows (`imul 0xa8` in the VecDeque buffer free), leaf `len` at 0x742
  (= 8 + 11 * 168 + 2), and keys compared unsigned (`cmp; seta; sbb`), so a `u64`-sized key and a 160-byte value.
  The value is dropped out of line (two calls to the tree `IntoIter` drop `0x5255470`).
* Stand-in: key `u64`, value `(L1Map<u64, [u32; 2]>, [u64; 16])`. `sweep.py m160bare` (internal) builds 950 bytes, no
  hit. `m160far` (one user in another module, global entry) builds 953 bytes and hits `0x4dc31d0` outside relocation
  fields. verify.py asserts the body (10 relocation fields, 0 other differences, 40-byte LSDA equal) and the global
  binding.
* Callees `0x5ba51e0`, `0x5255470` and `0x5168770` are not registered and not matched here (offline.log lists them).

Inferences: the value starts with a nested map of 16-byte plain rows. In a scratch run (not recorded), the inner type
`L1Map<u64, u64>` inside the full packet build gave a 903-byte body: that build also has the `k64_v64` users, a direct
entry user of the inner map type, which changes inlining. `[u32; 2]` rows have the same layout and no direct user in
this build. The node types are unknown.

## Global signed 32-bit key, Vec value (0x4dc2420; twin 0x4dc46c0 not registered, issue #3906)

Observations (sweep.log, offline.log, verify-output.json):

* `0x4dc2420` and `0x4dc46c0` (1448 B each) have leaf `len` at 0x13e (= 8 + 11 * 28 + 2), keys compared signed
  (`setl`/`setg` on 32-bit keys at leaf offset 0x118), and a 24-byte value whose drop frees `cap * 16` bytes.
* Stand-in: key `i32`, value `Vec<[u64; 2]>`. `sweep.py v16bare` (internal) builds 1432 bytes, no hit. `v16far`
  (global entry) builds 1448 bytes and hits both FDEs outside relocation fields. `v16u32far` (`u32` key) builds 1448
  bytes with 33 differences. `v16nzfar` (`NonZeroI32` key) builds the same hit as `i32`.
* verify.py asserts `0x4dc2420` (14 relocation fields, 0 other differences, 56-byte LSDA equal) and the global binding.
* `0x4dc46c0` is **not registered**. Its direct calls (offline.log, objdump) go to the same `dying_next` (`0x51dcbd0`)
  and `binary_search_by` (`0x57f6ed0`) as `0x4dc2420`, but to other `Vec` `from_iter` (`0x5b9ed90` vs `0x5b908b0`)
  and tree `from_iter` (`0x51652e0` vs `0x515cfe0`) instances. One build symbol cannot stand for both: with one
  layout the build shares all callees; with a second key/element type it shares none (scratch build, not recorded).

Inferences: the pair looks like the same K/V instantiated twice, for example in two crates, where shared callees come
from a common upstream copy. A two-crate build would be needed to register `0x4dc46c0`. The node types are unknown.

## Global u64-key, 128-byte value with a String (0x2db7800, issue #3906)

Observations (sweep.log, offline.log, verify-output.json):

* `0x2db7800` (1453 B) has 136-byte rows (`shl 7` plus `rax*8`), leaf `len` at 0x5e2 (= 8 + 11 * 136 + 2), keys
  compared unsigned (`seta`), and an inline value drop that frees a byte buffer whose capacity and pointer sit at
  value offsets 0x50 and 0x58.
* Stand-in: key `u64`, value `S128` = `repr(C)` (`[u64; 10]`, `String`, `[u64; 3]`). `sweep.py s128bare` (internal)
  builds 1453 bytes with 55 differences. `s128far` (global entry) builds 1453 bytes and hits `0x2db7800` outside
  relocation fields. `s128i64far` (`i64` key) gives 32 differences. `s128nfar` (same fields without `repr(C)`, so
  rustc may reorder them) gives 485 differences.
* verify.py asserts the body (14 relocation fields, 0 other differences, 56-byte LSDA equal) and the global binding.

Inferences: the value is 128 bytes with one owned byte buffer (a `String` or `Vec<u8>`) at offset 0x50 and plain
data elsewhere. The node types are unknown.

## Global 20-byte key, 104-byte value with a Vec (0x3cd5240, issue #3906)

Observations (sweep.log, offline.log, verify-output.json):

* `0x3cd5240` (1522 B) has 128-byte rows (row loop steps 0x80), leaf `len` at 0x55e (= 8 + 11 * 124 + 2), 20-byte keys
  (`memcmp` through a register call, stride `lea rax*4; *5`), and an inline value drop that frees `cap * 24` bytes for
  a buffer whose capacity and pointer sit at value offsets 0x18 and 0x20 (tree values step 0x68 = 104).
* Stand-in: key `[u8; 20]`, value `V104` = `repr(C)` (`[u64; 2]`, `Vec<[u64; 3]>`, `[u64; 8]`). `sweep.py b104bare`
  (internal) builds 1521 bytes, no hit. `b104far` (global entry) builds 1522 bytes and hits `0x3cd5240` outside
  relocation fields. `b104offfar` (the `Vec` 8 bytes later) gives 6 differences, all in the field offsets.
* verify.py asserts the body and the global binding (counts in the table above and offline.log).

Inferences: the value is 104 bytes with one owned vector of 24-byte plain elements starting at offset 0x10. The node
types are unknown.

## Global 48-byte tuple key, 64-byte nested-map value (0x2db6ba0, issue #3906)

Observations (sweep.log, offline.log, verify-output.json):

* `0x2db6ba0` (1183 B) has 112-byte rows (dealloc `cap * 0x70`), leaf `len` at 0x4da (= 8 + 11 * 112 + 2) with keys
  after the values at 0x2c0, and an inline tree search that compares each 48-byte key with a 32-byte `memcmp`
  through a register call, then two unsigned u64s at key offsets 0x20 and 0x28. Its row drop (`0x24fd330`, calling
  `0x24b0330`) frees a nested L1Map at value offset 0 (ring `cap * 96` or tree) and nothing else.
* Stand-in: key `([u8; 32], u64, u64)`, value `(L1Map<u64, [u64; 11]>, [u64; 4])`. `sweep.py t48bare` (internal)
  builds 1183 bytes with 81 differences, no hit. `t48far` (global entry) builds 1183 bytes and hits `0x2db6ba0`
  outside relocation fields; no other unregistered FDE of that length matches.
* verify.py asserts the body and the global binding (counts in the table above and offline.log).

Inferences: the key is a 32-byte array followed by two u64 fields ordered lexicographically; the value is 64 bytes
and starts with a nested L1Map of 96-byte plain rows. In scratch sweeps (not recorded) inner maps
`L1Map<[u8; 32], [u64; 8]>` and `L1Map<[u8; 20], [u64; 9]>` gave the same body. The node types are unknown.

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
* Whether the remaining entry-pattern functions are `L1Map::entry` instances (a prologue scan found 106 unregistered
  ones before the six nested-map rows were registered; scan not recorded).
* The callees of the six nested-map entries. None of them is matched here.
* The original build flags. `candidate.rs` is built as a cdylib with ThinLTO and 16 codegen units.

## [u8; 16] key, u64 value (0x3cd39b0, issue #3928)

* Observed: the entry calls the registered VecDeque search `0x4553d60` (assets packet: `([u8; 16], usize)` rows) and
  the registered `dying_next` `0x390cf80`, whose leaf node has `parent` at 0xb0, `parent_idx` at 0x110, `len` at 0x112 and
  edges at 0x118, i.e. eleven 16-byte keys then eleven 8-byte values. The buffer free uses `3 * capacity` words (24-byte rows).
* Inferred: K is a 16-byte, align-1 key and V an 8-byte plain value. `[u8; 16]` and `u64` are layout stand-ins; the node
  types are unknown. offline.log records the objdump lines behind these offsets.
* The only rel32 caller is `0x3c48fbf`, in the staking cluster.

## Reproduction

```sh
python3 -B research/work-items/RE-008-node115-l1map-entry-layouts/verify.py
(cd research/work-items/RE-008-node115-l1map-entry-layouts && sha256sum -c MANIFEST.sha256)
```

Requires rustc 1.95.0, binutils and the pinned 115 artifact. No captured binary is executed. `--write`
regenerates the `source-*.hex` files and `records.json`; without it the script asserts they are current.
