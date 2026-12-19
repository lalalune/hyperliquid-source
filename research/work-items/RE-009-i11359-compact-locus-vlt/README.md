# RE-009 #11359: compact Locus `vlt` under root slot 0 (child 12)

- Component ID: `abci`, hl-node #115 root inputs under #11359 (synchronization and validation with the real formats).
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`, 105,896,032 bytes, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: branch `claude/i11359` on origin/main `5de5e7f0fb`, after [RE-009-i11359-compact-locus-msc](../RE-009-i11359-compact-locus-msc/README.md).
- Claim status: observation for the bindings below, re-derived from the ELF by `verify.py`. The Rust reader is independently authored. Slot 0, slot 31 and every root-level gate remain open.
- Scope included: the compact reader for Locus child 12 `vlt` (Locus `+0xa18`, 32 bytes) in `hl-node`. This covers the vault map in ring and tree forms, the 184-byte Vault value with its thirteen columns, the nested follower map in ring and tree forms, the relationship enum with its Address set payload, and the status enum.
- Scope excluded: the other seven unread Locus children (`cls`, `scl`, `ftr`, `ust`, `blp`, `ctr`, `uac`), slot 31, any #115 root value, checkpoint authentication, certificates and replay.

## What changed

- `src/hl-node/src/checkpoint_root/locus_vlt.rs` (new) reads `vlt` from the compact image and its borrowed allocations. `locus::children` fills child 12.
- `ring_maps::entries` (new, `pub(super)`) visits one map's (key, value) pairs in ring or tree form. `ring_maps::project` now calls it, so the existing readers keep the same order and duplicate-key check. The follower map needs `entries` because the maps of every vault write into one shared destination.
- `ring_maps/trees.rs` gains the two tree layouts that these iterators read (strides 72 and 208).

For a zero compact image the report now reads:

```text
... locus missing 7/16 children [0.1] cls [0.2] scl [0.3] ftr [0.4] ust [0.8] blp [0.10] ctr [0.11] uac
```

## Evidence

All addresses are ELF VAs. `verify.py` authenticates the target and re-runs the [Locus capture table verifier](../RE-009-node115-locus-context-root-captures/README.md). It then checks:

- 60 instruction sites in 12 FDE-bounded bodies;
- 25 descriptors (size, visit, create) and 4 relocation slots;
- 3 thunks;
- the child lists of five struct visitors, read from their stack stores;
- two map visitor templates;
- one twin comparison;
- two executed tree-iterator layout probes.

| Raw path under `[0,12]` | Field | Compact input | Binary evidence |
| --- | --- | --- | --- |
| (whole) | `vlt` | Locus `+0xa18` | Captures row `0.12`: descriptor `0x6479510` (size 32, visit `0x3c64570`, create `0x3b83660`). |
| `[0]`, `[1]`, `[2]` | keys, values, count | ring or tree map | The [tracker traversal analyser](../RE-009-node115-tracker-map-traversal/README.md) gives the shared dispatch template for `0x3c64570`. The loop template is the same after label renumbering. The visitor uses `imul $0xd0` where other visitors use a lea chain. Results: stride `0xd0`, value `+0x18`, tree iterator `0x37c7f00`, runner call `0x3c64870` (`0x41adc70`). Key descriptor `0x6477bd8` (`0x3c6471b`): `0x150d9e0` = `jmp *0x64df600` → 20-byte writer `0x141b9b0`. Value descriptor `0x6477c00` (`0x3c64722`): size 184, visit `0x44e6290`. Count descriptor `0x6473ff8` (`0x3c64834`). |
| tree form | 208-byte rows | node layout | `0x37c7f00` is executed by the [traversal emulator](../RE-009-node115-tracker-map-traversal/README.md) probe: parent `+0`, parent edge `+0x8cc`, length `+0x8ce`, edges `+0x8d0`. Its return block (`0x37c80c1`-`0x37c80d9`) gives keys `+0x7f0+20*i` and values `+8+0xb8*i`. |
| `[1,0..12]` | Vault columns | value offsets | `0x44e6290` stores thirteen (field, descriptor) pairs at `[rsp+0x38+0x10k]` and requires a 13-child node (`0x44e63e9`). It then creates each child on its first visit (`0x8000000000000001` sentinel) and calls the descriptor's visit. Order: `+0x20` name, `+0x38` description (`0x6488430` → `0x141b610`: LE64 length, then the bytes from `+8`, via `0x141a8c0`); `+0x80` create time (`0x648c850` → `0x3d5e950`, the Context clock); `+0x8c` vault user, `+0xa0` leader (`0x64884d0` → Address); `+0x50` user states; `+0x70` leader commission (`0x648c8a0` → `0x1419900`, 8 stored bytes); `+0xb4` is_closed (`0x64884f8` → byte `0x1419d40`); `+0x78` lockup (`0x648c8c8` → `0x1603ec0` = `jmp *0x64df4d0` → `0x1419900`); `+0xb5` allow_deposits; `+0` relationship; `+0xb6` always_close; `+0xb7` status. |
| `[1,5]` | user states | follower map at value `+0x50` | `0x648c878` → `0x3c4f3b0`. This is the shared template again: stride `0x48`, value `+0x18`, tree iterator `0x37c2a90`, runner `0x41adc70`, key `0x6476bc0` (Address), value `0x6476d78` (size 48, `0x44e79b0`), count `0x6473ff8`. Tree layout (executed probe and return block `0x37c2c61`-`0x37c2c77`): values `+0x30*i`, parent `+0x210`, keys `+0x218+20*i`, parent edge `+0x2f4`, length `+0x2f6`, edges `+0x2f8`. |
| `[1,5,1,0..3]` | follower record | 48-byte value | `0x44e79b0` passes four singleton groups to `0x41ad9a0`: `+0` (`0x648cdb8` → `0x44e78e0`), `+0x10` (`0x648cde0` → `0x47126a0`), and clocks at `+0x18` and `+0x24`. `0x44e78e0` passes `+0` (binary64, `0x1419900`) and `+8` (`0x648cd90` → `0x46f5490`) to `0x41ae280`. `0x46f5490` and `0x47126a0` each pass one qword (`0x14199b0`) and the zero-sized descriptor `0x6484b28`. That descriptor's visitor `0x41d6980` writes nothing, so the leaf it creates stays empty. |
| `[1,10]` | relationship | 32 bytes at value `+0` | `0x648c8f0` → `0x44e9a00`. It loads the tag qword (`0x44e9a05`). Tags 0 and 1 (`test rax, rax`; `cmp eax, 1`) put LE64 0 or 1 into child 1 (`lea rbx, [rcx+0x18]`, create slot `0x64df560`, writer slot `0x64df538`). Tag 2 passes (child 0, payload `+8`, `0x648d060`) and (child 1, tag 2, `0x6488138`) to `0x41aed60`. |
| `[1,10,0]` | Parent child addresses | Address set at `+8` | `0x648d060` → `0x450ffc0`. Its normalized body equals that of the `qus` visitor `0x4511e20` (236 instructions) except for one member-descriptor lea: `0x648e3d0` against `0x648e538`. Both of those descriptors reach the same writer slot `0x64df600`. So the members go to child 0 and the set length to child 1, as for `qus`. The node layout (members at `8+20*i`, length `+0xe6`, edges `+0xe8`) is the one `address_sets.rs` already reads. |
| `[1,12]` | status | byte at value `+0xb7` | `0x648c918` → `0x43d1450`: `cmp byte ptr [rdi], 1` selects LE64 1 or 0. That value is written through slots `0x64df560`/`0x64df538` into child 0 of a one-child branch (constructor `0x43d1400`: `mov edi, 0x18`, length 1). |

Every vault writes into the same value node. Each leaf column is therefore one stream across vaults in visit order, as for `uaR`'s per-user sets, which share the destinations of `0x41ae280`. The same holds for the follower map: its keys, value columns and per-vault counts accumulate in one map node. Keys and values appear only once some vault has a follower. The relationship's set branch appears only once some vault is a Parent.

The field names come from the 13-field `Vault`, `VaultUserState`, `VaultRelationship` and `VaultStatus` deserializers in [RE-002-node115-serde-family-b](../RE-002-node115-serde-family-b/README.md) (`harness/l/src/trackers.rs`). The hash layout does not depend on them.

## Implementation and tests

The Rust is new MIT code. `vlt` is unknown (`None`) unless every buffer and node it needs is supplied and consistent. The following are local fixture admission rules, not claims about the native visitors:

- a bool or status byte above 1;
- a relationship tag above 2;
- a nonempty string without a buffer, or one that is not UTF-8;
- a duplicate key in either map;
- a map or set whose count disagrees with its nodes.

`src/hl-node/tests/checkpoint_locus_vlt.rs` (6 tests) builds expected trees column by column from independently stated Vault records. It takes the field offset from the pinned `captures.tsv`. The tests cover:

- an empty map (count only);
- a wrapped ring of two vaults, one Parent with two followers and one Child with none. Reversing the ring order changes the tree;
- three vaults whose followers and Parent sets share one destination, including a Parent with an empty set;
- vaults without followers or Parents, where those branches are absent and only counts and tags remain;
- the tree forms of both maps, which give the same subtree as the ring forms;
- twelve corruptions, each of which leaves only `[0.12] vlt` unknown.

`checkpoint_locus.rs` now expects nine known children on a zero image.

## Reproduce

From the repository root, on Linux x86-64 with Python 3.12, capstone 5.0.7, Rust 1.95.0 and the pinned target:

```sh
python3 -B research/work-items/RE-009-i11359-compact-locus-vlt/verify.py --cargo
```

`verify.py` rejects 25 of 25 mutation controls:

- 8 relocation rebindings;
- 7 instruction edits: two vault field offsets, the status compare, the relationship child, the Parent tag, a follower clock offset and the 208-byte tree key array;
- 10 edits to the Rust constants, the column order, the child wiring and both tree layouts.

Output is in [offline.log](offline.log). This was static analysis only. The two layout probes run the iterators' own instructions in the repository's x86 interpreter over synthetic node images. No captured executable was run, and no network, chain data, key, signing or paid sync was involved.

## Results and limitations

- Locus children with readers: 9/16 (`ctx`, `chn`, `pdl`, `uaR`, `qus`, `vlt`, `hcm`, `pmu`, `msc`), up from 8/16.
- Root slots still missing for any compact image: 2/59 (0 `locus`, 31 `hyper_evm`). `compute_state_root` still refuses, so no #115 root value is produced or claimed.
- The tests use synthetic compact images. No real #115 compact capture or raw ABCI reference tree is available, so real parity remains open.
- The accumulate-on-shared-node behaviour of runners `0x41adc70`, `0x41ae280` and `0x41ad9a0` is taken from the packets cited above. It is not re-executed here.
- No byte-window registry change, and no progress gate is requested.

Next question: `uac` (`+0x9b0`, visitor `0x46a5870`). It is a 72-byte indexed table with 232-byte rows and the 23-leaf activity record `0x3b83280`; [RE-009-node115-rmp-locus-uac-root](../RE-009-node115-rmp-locus-uac-root/README.md) fixes the named-side layout.
