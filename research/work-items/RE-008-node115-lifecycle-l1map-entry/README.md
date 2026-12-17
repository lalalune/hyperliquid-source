# RE-008 node 115: L1Map<K, V>::entry (0x3cd6600) and its Vec from_iter callee (0x3da86b0)

Status: **two functions matched, relocation-qualified.** The complete `.text` FDEs `0x3cd6600..0x3cd6a4f`
(1103 bytes, `L1Map::entry`) and `0x3da86b0..0x3da8951` (673 bytes, `Vec<(K, V)>::from_iter` over a `BTreeMap`
`IntoIter`) equal the post-ThinLTO object sections of one rustc 1.95.0 build of `candidate.rs` outside their 9 and
14 relocation fields, and their LSDAs (36 and 64 bytes) are equal. The module source is the foundation
[`src/node115-base/src/l1_map.rs`](../../../src/node115-base/src/l1_map.rs) **verbatim** (verify.py asserts the
prefix of `l1map.rs` equals that file), with three callers appended. All direct `.text` call destinations of
both bodies other than the `_Unwind_Resume` PLT stub are matched here or in registered windows; the GOT slots
resolve as listed below. This packet does not close the staking identity gate.

## Observations (asserted by verify.py)

| Fact | Value |
| --- | --- |
| Target | `artifacts/node/115/hl-node`, SHA-256 `a6e2897c...5301` |
| FDEs | `0x3cd6600..0x3cd6a4f` (LSDA `0x2ffba8`); `0x3da86b0..0x3da8951` (LSDA `0x30b9f8`) |
| rel32 callers of `0x3cd6600` (all) | `0x3c35f86` in FDE `0x3c35a10..0x3c35fdb` (callee of `c_staking_validator_lifecycle`), `0x3c3cdec` in `0x3c3c260..0x3c3cfb1`, `0x3ce3679` in `0x3ce3660..0x3ce37c7` |
| rel32 callers of `0x3da86b0` (all) | `0x3c3636c`, `0x3c3660f`, `0x3c367b8`, `0x3c369d6` in FDE `0x3c35fe0..0x3c36b95`; `0x3cd66c4` in `entry` |
| Direct calls of `entry` | `0x3da86b0` (this packet), `0x3905a40` (`node115-rust-vendor-w5-rust-alloc-3905a40`), `0x4552ba0` (`node115-foundation-map-search-4552ba0`), `0x3891b30` (`node115-fde-twin-3891b30`), `_Unwind_Resume` PLT `0x63f0a50` |
| Calls of `0x3da86b0` | `0x3905a40` (dying_next), `0x43bd910` (`node115-coll-w12-43bd910`), `_Unwind_Resume` PLT; GOT `0x64df480` -> `0x6355830` (`node115-native-w3-tls-0315`), `0x64df498` -> `0x141e264` (`node115-std-141e264`), `0x64df4c0` -> `0x1680cab` (`node115-std-1680cab`), `0x64df4a0` |
| GOT calls of `entry` | `0x64df4a0` (`R_X86_64_RELATIVE` -> `0x635de30`, `node115-native-w3-tls-0320`), `0x64dfb50` (`R_X86_64_GLOB_DAT memcmp`) |
| Compiled bodies | 1103 and 673 bytes, 0 differences outside relocation fields; each relocation resolves to the destination above |
| Source symbol binding | `entry` local (`t`): rustc internalized it because all users share its codegen unit; `from_iter` global (`T`) |
| LSDAs | 36 and 64 bytes, byte-equal, no relocations in the source `.gcc_except_table` sections |
| Negative control | `control-other-module.rs` (same `l1_map.rs`, users in the crate root): `entry` global (`T`), 1103 bytes, 35 differences from `0x235` (offsets listed in verify-output.json) |

All numbers are in [verify-output.json](verify-output.json) and [offline.log](offline.log).

## Inferences

* `0x3cd6600` is the foundation `L1Map<K, V>::entry` with a 20-byte key (memcmp length 20 at row offset 0, through the
  registered ring search `0x4552ba0`) and a 12-byte value in 32-byte rows. `K = [u8; 20]` newtype and
  `V = {NonZeroI32, u32, u32}` are layout stand-ins: `0x3da86b0` ends its copy loop when the first value word
  is 0 (the `Option<(K, V)>` niche), and the caller at `0x3c35f8b` compares the value as one signed and two
  unsigned 32-bit words (an `Ord` max update). The node type names are not known. With a plain `i32` first field
  the same build gives a 689-byte `from_iter` (scratch trial, not recorded); `entry` is the same either way
  (verify.py records only the NonZero build).
* `0x3da86b0` is the `Vec` collection inside `L1Map` demotion (`BTreeMap` -> `VecDeque` below 32 rows); it
  sizes the allocation from the iterator length before the first element.
* The control shows that the returned-entry register choice depends on linkage: with a global `entry` LLVM keeps the
  sret pointer in `rax`, with an internal one it does not. (Seen by reading the two disassemblies: the differing bytes are register
  fields in the return blocks.) So in #115 `entry` was most likely internal to the codegen unit of its callers.
* The match supports the present foundation `L1Map` source (enum layout, 64/32 thresholds, entry control flow) for
  this instance.

## Not established

* The node source types and the callers that own them (`0x3c35a10`, `0x3c3c260`, `0x3ce3660`, `0x3c35fe0`).
* The original build flags. `candidate.rs` is built as a cdylib with ThinLTO and 16 codegen units.
* Prose-only exploratory notes (not recorded here): with the callers in another module, these did not change the
  35-byte register difference: the RE-006 key-before-idx `VacantEntry` order, a bare `[u8; 20]` key, a tuple
  value, `-C debuginfo=2`, `-C overflow-checks=no`. With one codegen unit or fat LTO `entry` absorbed its callees.

## Reproduction

```sh
python3 -B research/work-items/RE-008-node115-lifecycle-l1map-entry/verify.py
(cd research/work-items/RE-008-node115-lifecycle-l1map-entry && sha256sum -c MANIFEST.sha256)
```

Requires rustc 1.95.0, binutils and the pinned 115 artifact. No captured binary is executed. `--write`
regenerates `source.hex` and `records.json`; without it the script asserts both are current.
