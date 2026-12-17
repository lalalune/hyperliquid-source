# RE-009 · Restore loader drop helpers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `abci` (issue #3923). The bounded question was whether independent Rust reproduces the two
drop functions that the landing pads of the restore loader `0x3c12800` call directly.

| Function | #115 half-open FDE | Instructions | Bytes equal before relocation | Equal outside RELA fields | Fields |
| --- | --- | ---: | ---: | ---: | ---: |
| Load context drop | `0x3d13a40..0x3d13a68` | 13 | 32 / 40 | 32 / 32 | 2 |
| Boxed state drop | `0x3d13b10..0x3d13b4e` | 19 | 48 / 62 | 46 / 46 | 4 |

Both bodies are relocation-qualified; neither is raw-equal. Only the boxed state drop (62 bytes) is registered
by this packet. Before it landed, [RE-002-node115-json-pair-cleanups-link](../RE-002-node115-json-pair-cleanups-link/)
placed a raw-equal linked dependency function at `0x3d13a40` (`drop_in_place<indexmap::Bucket<String, serde_json::Value>>`,
window `node115-json-pair-cleanups-3d13a40`). This packet adds no credit there. Its local rebuild of that body is a consistency check only. The loader
window itself is already credited to [RE-009-i3923-state-restore-height-verify](../RE-009-i3923-state-restore-height-verify/README.md).
This packet rebuilds it only as a consistency check (757 bytes, all 625 non-relocation bytes equal) and
claims no credit for it. No gate in `research/progress.json` changes.

## Observations (static)

* The loader calls `0x3d13b10` at `0x3c12aa0` in the pad that owns the boxed state (assertion failure and
  post-load calls). It calls `0x3d13a40` at `0x3c12ac9` in the shared cleanup that still owns the load context.
  The script checks that the local loader relocations at those two call sites name the same local symbols
  that are compared here.
* `0x3d13a40` frees the buffer at context `+0`/`+8` with `_rjem_sdallocx(ptr, cap, 0)` through GOT slot
  `0x64df4a0`. It then tail-jumps to `0x3932230` with context `+0x18`. That target is the registered
  dependency window `node115-rust-alloc-storage-restore-dispatch-3932230`. In the local build the same jump
  names `<BTreeMap<K, V, A> as Drop>::drop`.
* `0x3d13b10` calls `0x3d14c80` (3,627-byte FDE) with the box, then tail-jumps to `_rjem_sdallocx(box, 0x42c8, 0)`.
  Its landing pad frees the same allocation and resumes through `_Unwind_Resume` at `0x63f0a50`.

## Inferences and model

* The RE-002 placement means the load context of the loader is laid out at least like a `(String, serde_json::Value)`
  bucket: a `String` at `+0` and an owned value at `+0x18` whose release is `0x3932230`. Byte equality cannot
  separate that name from the local stand-in below, because both bodies free a string and tail-jump to the same release
  function. The RE-002 name is the better-supported one.
* [lib.rs](probe/src/lib.rs) models the context as a `String` followed by a `BTreeMap<String, String>` and the state as a
  `0x42c8`-byte `repr(C)` struct. Only the offsets touched by the loader, the size and the owned tail are taken from
  the ELF. The tail fields (four maps and four string vectors) are stand-ins that give the state a separate,
  unwinding drop function. They are not the native field list. The key and value types of the map are not established.
* `discard` in [main.rs](probe/src/main.rs) is a second owner of an unboxed state. Without it the single-caller
  state drop was inlined into the box drop (622 bytes in a development build). With an array of maps instead of
  distinct fields it was a 148-byte loop. A `Vec<String>` context tail made the drop non-unwinding and changed the
  loader to 725 bytes. These were development observations; the script does not recheck them.
* Callee names (`find_checkpoint`, `resolve_state_tag`, `load_state` and the rest) are local labels. Their bodies are not claimed.

## Not established

* The identity of `0x3d14c80` (the full state drop) and of every native state field.
* The key and value types of the map. Only the release function address is bound.
* Unwind tables (LSDA and FDE contents) of both helpers. Only function bytes and relocation destinations are compared.

## Method and normalization

The script builds the probe with rustc 1.95.0 (the same experimental profile as the
[maintenance packet](../RE-009-node115-abci-maintenance-identity/README.md): bridge crate with crate-scoped
`-Zshare-generics`, boundary crate with ThinLTO, eight codegen units and import limit 110). The original build
flags are unknown. It requires the pinned digest, real `.text` FDE extents and whole ET_REL `STT_FUNC` sections.
Only four-byte PC32, PLT32 and GOTPCREL displacements at the decoded native operand offsets (addend -4) are
excluded. Every destination is read back from the ELF: GOT slots must resolve to `_rjem_sdallocx`, direct targets
are checked by symbol and their native FDE digests are recorded. Each helper also rejects an opcode mutation and
detects a displacement mutation by destination readback.

## Reproduction

Run from the repository root with the cached locked crates (`cargo fetch` once), Python with Capstone 5.0.7 and rustc 1.95.0.
No captured executable is launched. Output directories are disposable.

```sh
p=research/work-items/RE-009-node115-abci-restore-drop-helpers
CARGO_NET_OFFLINE=true python3 -B "$p/helpers.py" --out work/abci-drop-check
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

See [offline.log](offline.log). [compiled.json](compiled.json) keeps raw differences, relocation records and
bindings. [bodies.bin](bodies.bin) holds both local bodies back to back (40 + 62 bytes).
