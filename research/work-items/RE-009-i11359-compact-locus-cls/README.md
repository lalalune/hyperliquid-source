# RE-009 #11359: compact Locus `cls` under root slot 0 (child 1), 15 of 19 row fields

- Component ID: `abci`, hl-node #115 root inputs under #11359 (synchronization and validation with the real formats).
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`, 105,896,032 bytes, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: branch `claude/i11359` on origin/main, after [RE-009-i11359-compact-locus-ftr](../RE-009-i11359-compact-locus-ftr/README.md).
- Claim status: observation for the bindings below, re-derived from the ELF by `verify.py`. The two vector visitors, the margin-mode visitor, the leaf writers and the four maps are also executed on synthetic inputs with `tools/x86_115.py`. The Rust reader is independently authored. Slot 0, slot 31 and every root-level gate remain open.
- Scope included: the compact reader for Locus child 1 `cls` (Locus `+0x7c0`, a 24-byte vector of 0x510-byte Clearinghouse rows) in `hl-node`. It covers the outer vector, the count, and 15 of the 19 row children: PerpMeta (universe assets, pdi, margin tables with their tiers, collateral token and name), the five qword-and-unit fields, the two byte fields, the daily-volume map, the three distance maps, the two clocks and the binary64 scale.
- Scope excluded: the row children `user_states` (+0x60, `0x44fd0f0`), `oracle` (+0x148, `0x3918770`), `halted_assets` (+0x4c8, `0x450f8a0`) and `moh` (+0x378, `0x44e7700`). Because every row writes into these children, a nonempty `cls` stays unknown (`None`) until they have readers. Also excluded: `scl`, `ctr`, slot 31, any #115 root value, checkpoint authentication and replay. Field names come from the [root layout packet](../RE-009-node115-clearinghouse-root-layout/README.md); the Rust labels (`tier`, `margin_table`, ...) are local.

## What changed

- `src/hl-node/src/checkpoint_root/locus_cls.rs` (new) reads `cls` from the compact image and its borrowed allocations. `locus::children` fills child 1. An empty vector is complete: the native vector visitor creates no row child, so the subtree is the count leaf alone. A nonempty vector returns `None` after the 15 read children are validated.
- `locus_ftr.rs`: `Sink` and its writers, `Map`, `map`, `branch`, `at`, `word` and `Allocs` become `pub(super)` so that `cls` uses the same stream model. Their behaviour is unchanged. The ftr verifier, which reads that file, is re-run and passes.
- `tests/checkpoint_locus.rs` now expects 14 known children on a zero image (missing `scl`, `ctr`). Five unit tests in `locus_cls.rs` check the 15 read children on two-row inputs.

For a zero compact image the report now ends:

```text
; locus missing 2/16 children [0.2] scl [0.10] ctr
```

## Evidence

All addresses are ELF VAs. `verify.py` authenticates the target, re-runs the [Locus capture table verifier](../RE-009-node115-locus-context-root-captures/README.md) and the ftr packet verifier (its lane runners `0x41ae280`, `0x41adc70`, `0x41ad9a0` and `0x41ad070` are executed there). It then checks:

- 45 descriptors (size, visit, create) through relative relocations, 7 relocation slots, 9 thunks, 14 constructors (child counts) and 12 instruction sites;
- the field loop `0x4504270`: 19 (field, descriptor) pairs from its stack stores, the 19-child test at `0x4504482` and the loop end `cmp rcx, 0x1c8` at `0x4504735`;
- the lanes of 5 group visitors and the option `0x45140f0`.

It executes, with the shared interpreter:

- the vector visitors `0x3d67690` (`0x43cfeb0` is `jmp 0x3d67690`) and `0x3d6af40` with lengths 0, 1 and 3. Elements at `ptr + stride*i` go to lane 0 (strides `0x510` and `0x20`; element descriptors `0x647a010` and `0x647a588`). A stack copy of the stored length goes to lane 1 (`0x6479f20`).
- the margin-mode visitor `0x3d1dc20` on tag bytes 0, 1, 2, 3, 0x7f and 0xff. Byte 0 is written as code 0, byte 1 as code 1, every other byte as code 2. The code is a qword written into **child 0** of the visitor's one-child node (constructor `0x3bcc9c0`; child created through slot `0x64df560`). With no child it returns 2 and writes nothing.
- the leaf writers: u32 `0x141b470` appends 4 bytes; `0x141b700` and `0x1419620` append 1 byte each; qword, binary64, byte and the date writer (`0xfd0645` gives day 738985), as in the ftr packet.
- the four map visitors with the [tracker traversal emulator](../RE-009-node115-tracker-map-traversal/README.md): ring order on 515 layouts each, and the tree arm with the map's own iterator (79 in-order runs each).

| Raw path under `[0,1]` | Compact input | Binary evidence |
| --- | --- | --- |
| (whole) | Locus `+0x7c0`, 24 bytes | Captures row `0.1`: descriptor `0x64793a8` (size 0x18, visit `0x43cfeb0`, create `0x43cfe60`, 2 children). |
| `[0]` | 0x510-byte rows | `0x647a010` → `0x4504270` (create `0x43d1030`, 19 children). |
| `[1]` | length `+0x10` | qword `0x6479f20`. |
| `[0,0]` | row `+0`, 0x60 bytes | PerpMeta `0x3d1c950` (5 lanes, `0x41ad070`): universe `+0` (`0x3d6af40`), pdi `+0x50` (`0x457d480` → qword), margin tables `+0x30` (`0x3c69f80`), collateral token `+0x58` (`0x4302e70` → qword), name `+0x18` (`0x4303b90` → `0x141a8c0`: LE64 length, then the bytes). |
| `[0,0,0,0]` | 0x20-byte assets | `0x44f5dc0` (4 lanes): byte `+0x1d` (`0x1419620`), String `+0`, u32 `+0x18` (`0x43d0cb0` → `0x141b470`), mode `+0x1c` (`0x3d1dc20`, path `[...,3,0]`). |
| `[0,0,2]` | map `+0x30` | `0x3c69f80`: u32 → 64 bytes, stride `0x48`, value `+8`, iterator `0x37cd760`, tree slots (0x2c0, 0x2c8, 0, 0x40, 0x2f6, 0x2f8). Value `0x392b600` (3 lanes): String `+0` (`0x141b610`), map `+0x18`, qword `+0x38`. |
| `[0,0,2,1,1]` | table `+0x18` | `0x3c62770`: qword-and-unit key → 32 bytes, stride `0x28`, value `+8`, iterator `0x37c9030`. Value `0x391b9b0` (3 lanes): byte `+0x18` (`0x44fe280` → `0x141b700`), qword-and-unit `+0x10`, option `+0` (`0x45140f0`: `cmp dword ptr [rdi], 1`; Some → `add rdi, 8`, qword-and-unit `0x648eb70`; tag tuples `0x648e5d8`/`0x648e5e8` in child 1). |
| `[0,3]`, `[0,4]`, `[0,6]`, `[0,7]`, `[0,18]` | `+0x4a8`, `+0x4b0`, `+0x4b8`, `+0x4c0`, `+0x4e8` | qword-and-unit `0x47126a0`, `0x46f5490` (constructors `0x46f53f0` and `0x46f5440` both make 2 children). |
| `[0,5]`, `[0,11]` | `+0x508`, `+0x509` | byte `0x1419d40`; `0x44fe280` → `0x141b700`. |
| `[0,8]` | map `+0x2f8` | `0x3c650b0`: date → 16 bytes (`0x37ba370`: qwords `+0`, `+8`), stride `0x18`, value `+8`, iterator `0x37c4c80`. The key is written as its day number (`0x150d550` → `0x141bdb0`). |
| `[0,10]`, `[0,15]`, `[0,16]` | maps `+0x318`, `+0x338`, `+0x358` | `0x3c60970`: qword (`0x3916050`) → binary64, stride `0x10`, value `+8`, iterator `0x37ca280`. |
| `[0,12]`, `[0,13]` | `+0x4f0`, `+0x4fc` | clock `0x3d5e950`. |
| `[0,14]` | `+0x4e0` | binary64 `0x46f3230` → `0x1419900`. |

Every row, asset, map entry and tier writes into the same destination, so each leaf is one stream in visit order. Per-row lengths and counts are streams too.

### Correction to an earlier packet

The [universe packet](../RE-009-node115-clearinghouse-universe-root/README.md) places the margin-mode stream at relative `[0,3]`. Executing `0x3d1dc20` shows that the code qword goes into child 0 of a one-child node, so its leaf is at `[0,3,0]`. The earlier packet is left unchanged; the Rust reader and the unit test use `[0,3,0]`.

## Implementation and tests

The Rust is new MIT code that reuses the ftr stream model. These local admission rules make `cls` unknown. They are not claims about the native visitors:

- a vector or map with a nonzero length and a missing or short buffer;
- a margin mode byte above 2 (it is not a Rust value; natively every such byte is code 2) or a tier option tag above 1;
- a String with a missing buffer or invalid UTF-8;
- duplicate map keys or a map that `ring_maps` rejects.

The five unit tests in `locus_cls.rs` use two-row inputs. They cover:

- the empty vector: only the count leaf;
- row-ordered columns for every scalar child, with empty Strings writing their LE64 length;
- universe assets, including names, u32 ids, modes 0 and 2 at `[...,3,0]` and the per-row universe lengths;
- the margin table, tier, daily-volume and distance maps with their keys, values and per-row counts, and a None tier;
- six corruptions: a bad mode, a missing asset buffer, a bad tier tag, a duplicate map key, and a null pointer and a short buffer for the outer vector.

## Reproduce

From the repository root, on Linux x86-64 with Python 3.12, capstone 5.0.7, Rust 1.95.0 and the pinned target:

```sh
python3 -B research/work-items/RE-009-i11359-compact-locus-cls/verify.py --cargo
```

`verify.py` rejects 22 of 22 mutation controls:

- 6 relocation rebindings;
- 1 instruction edit (the 19-child test);
- 2 executed edits: the outer stride (`add r13, 0x500`) and the margin-mode tag-1 test;
- 13 edits to the Rust constants, map slots and key width, unread list, lane offsets, mode path, date key and child wiring.

Output is in [offline.log](offline.log). This was static analysis and interpretation of isolated functions only. No captured executable was run, and no network, chain data, key, signing or paid sync was involved.

## Results and limitations

- Locus children with readers: `cls` is complete only for an empty vector; 15/19 row children are read. On a zero compact image, 14/16 Locus children are known (missing `scl`, `ctr`).
- Root slots still missing for any compact image: 2/59 (0 `locus`, 31 `hyper_evm`). `compute_state_root` still refuses, so no #115 root value is produced or claimed.
- No real #115 compact capture or raw ABCI reference is available, so real parity remains open.
- No byte-window registry change, and no progress gate is requested.

Next question: `halted_assets` (`0x450f8a0`, a qword B-tree set: descriptors `0x648e380`, `0x648e1f0`), then `user_states` (`0x44fd0f0`, 6 lanes: table `0x46a4e20` +0, Address set +0xb0, byte +0xe0, map `0x3c53b00` +0x90, `0x43d9e00` +0x48, `0x43d1660` +0xc8), `oracle` (`0x3918770`, 9 lanes) and `moh` (`0x44e7700`, 12 descriptors).
