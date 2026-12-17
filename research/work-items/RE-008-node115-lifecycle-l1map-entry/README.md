# RE-008 node 115: L1Map<K, V>::entry callee of the validator lifecycle (0x3cd6600)

Status: **one function matched, relocation-qualified.** The complete `.text` FDE `0x3cd6600..0x3cd6a4f` (1103 bytes)
equals the post-ThinLTO object section of `L1Map::entry` from a rustc 1.95.0 build of `candidate.rs` outside its 9
relocation fields, and its 36 LSDA bytes are equal. The module source is the foundation
[`src/node115-base/src/l1_map.rs`](../../../src/node115-base/src/l1_map.rs) **verbatim** (verify.py asserts the
prefix of `l1map.rs` equals that file), with three callers appended. One call destination (`0x3da86b0`) is not
matched or registered yet. This packet does not close the staking identity gate.

## Observations (asserted by verify.py)

| Fact | Value |
| --- | --- |
| Target | `artifacts/node/115/hl-node`, SHA-256 `a6e2897c...5301` |
| FDE | `0x3cd6600..0x3cd6a4f`, LSDA at `0x2ffba8` |
| rel32 callers (all of them) | `0x3c35f86` in FDE `0x3c35a10..0x3c35fdb` (callee of `c_staking_validator_lifecycle`), `0x3c3cdec` in `0x3c3c260..0x3c3cfb1`, `0x3ce3679` in `0x3ce3660..0x3ce37c7` |
| Direct calls | `0x3da86b0` (unregistered), `0x3905a40` (`node115-rust-vendor-w5-rust-alloc-3905a40`), `0x4552ba0` (`node115-foundation-map-search-4552ba0`), `0x3891b30` (`node115-fde-twin-3891b30`), `_Unwind_Resume` PLT `0x63f0a50` |
| GOT calls | `0x64df4a0` (`R_X86_64_RELATIVE` -> `0x635de30`, `node115-native-w3-tls-0320`), `0x64dfb50` (`R_X86_64_GLOB_DAT memcmp`) |
| Compiled body | 1103 bytes, 0 differences outside relocation fields; each relocation resolves to the destination above |
| Source symbol binding | local (`t`): rustc internalized `entry` because all users share its codegen unit |
| LSDA | 36 bytes, byte-equal, no relocations in the source `.gcc_except_table` section |
| Negative control | `control-other-module.rs` (same `l1_map.rs`, users in the crate root): `entry` global (`T`), 1103 bytes, 35 differences from `0x235` (offsets listed in verify-output.json) |

All numbers are in [verify-output.json](verify-output.json) and [offline.log](offline.log).

## Inferences

* `0x3cd6600` is the foundation `L1Map<K, V>::entry` with a 20-byte key (memcmp length 20 at row offset 0, through the
  registered ring search `0x4552ba0`) and a 12-byte value in 32-byte rows. `K = [u8; 20]` newtype and
  `V = {i32, u32, u32}` are layout stand-ins: the caller at `0x3c35f8b` inserts and then compares the value as one
  signed and two unsigned 32-bit words (an `Ord` max update). The node type names are not known.
* The control shows that the returned-entry register choice depends on linkage: with a global `entry` LLVM keeps the
  sret pointer in `rax`, with an internal one it does not. (Seen by reading the two disassemblies: the differing bytes are register
  fields in the return blocks.) So in #115 `entry` was most likely internal to the codegen unit of its callers.
* The match supports the present foundation `L1Map` source (enum layout, 64/32 thresholds, entry control flow) for
  this instance.

## Not established

* The node source types and the callers that own them; `0x3da86b0` (probably `Vec<(K, V)>` from a `BTreeMap`
  `IntoIter`, the demotion path): not matched. A trial in the same build gave 689 bytes against 673 (scratch only, not recorded).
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
