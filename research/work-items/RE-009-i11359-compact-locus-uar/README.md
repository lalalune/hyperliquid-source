# RE-009 #11359: compact Locus `uaR` under root slot 0 (child 7)

- Component ID: `abci`, hl-node #115 root inputs under #11359 (synchronization and validation with the real formats).
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`, 105,896,032 bytes, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: branch `claude/i11359` on origin/main `b27218609a`.
- Claim status: observation for the bindings below, re-derived from the ELF by `verify.py`. The Rust reader is independently authored. Slot 0, slot 31 and every root-level gate remain open.
- Scope included: the compact reader for Locus child 7 `uaR` (Locus `+0x9f8`) in `hl-node`. This covers the ring and tree map forms, the per-user B-tree enum sets, the seven enum arms and the resulting raw subtree.
- Scope excluded: the other nine unread Locus children (`cls`, `scl`, `ftr`, `ust`, `blp`, `ctr`, `uac`, `vlt`, `msc`), slot 31, any complete #115 state root, checkpoint authentication, certificates and replay.

## What changed

`src/hl-node/src/checkpoint_root/locus_uar.rs` reads `uaR` from the compact image and its borrowed allocation images. `locus::children` now also receives the allocation table and fills child 7. The Address map reuses `ring_maps::project`, now `pub(super)`, and its tree walker. These already read the ring and tree forms of other 48-byte Address maps. The per-user set walker and the enum columns are new.

For a zero compact image the report now reads `locus missing 9/16 children ... [0.4] ust [0.8] blp ...`. The empty map is known and hashes only its user count.

## Evidence

All addresses are ELF VAs. `verify.py` authenticates the target and re-runs the [Locus capture table verifier](../RE-009-node115-locus-context-root-captures/README.md). It then checks the following at exact instruction sites in five FDE-bounded bodies (48 sites), ten descriptors and two relocation slots:

| Fact | Binary evidence |
| --- | --- |
| `uaR` is Locus `+0x9f8`, descriptor `0x6479470`, visitor `0x3c52840`, constructor `0x3b83660` | captures.tsv row `0.7`. Relocations at `+0x18` and `+0x20` are checked again. |
| The field is a ring-or-tree Address map. Ring rows are 0x30 bytes: key at `+0`, value at `+0x18`. A word 0 of `0x8000000000000000` selects the tree form, read by iterator `0x37c3960` | The tracker traversal analyser ([RE-009-node115-tracker-map-traversal](../RE-009-node115-tracker-map-traversal/README.md)) re-derives the dispatch and loop. They equal that packet's recorded templates: stride `0x30`, value offset `0x18`, tree iterator `0x37c3960`, one runner call `0x41adc70` at `0x3c52b40`. |
| Key, value and count descriptors | Lea sites: `0x3c529ee` → `0x6476bc0` (size 20, Address writer `0x41f8050`), `0x3c529f5` → `0x6476fd0` (size 24, value visitor `0x4510ac0`), `0x3c52b04` → `0x6473ff8` (qword `0x14199b0`) on the count read from `+0x18` at `0x3c52851` |
| Tree form layout for 48-byte rows: parent `+0`, keys `+0x110+20*i`, values `+8+24*i`, parent edge `+0x1ec`, length `+0x1ee`, edges `+0x1f0` | `0x37c3a60`, `0x37c3b29`, `0x37c3b33`, `0x37c3a6f`, `0x37c398b`, `0x37c3aa3`. This is the existing `trees.rs` stride-48 row, checked against this iterator. |
| Each value is a B-tree set (root `+0`, height `+8`, length `+0x10`). Set node: 16-byte records at `16*i`, parent `+0xb0`, parent edge `+0xb8`, length `+0xba`, edges `+0xc0` | Value visitor `0x4510ac0`: `0x4510b41`, `0x4510b63`, `0x4510ad1`, `0x4510b8e`/`0x4510b92`, `0x4510cb0`, `0x4510cc3`, `0x4510bd7`, `0x4510c20`, `0x4510ce5` |
| Every record goes to one shared enum branch (descriptor `0x648e448`, writer `0x3b82f10`, constructor `0x3b82eb0`). The per-user length goes to a separate qword stream (`0x648e1f0`). Both go through `0x41ae280` | `0x4510ba5`, `0x4510de4`, `0x4510e15`. The visitor reads the length before it walks the set and skips the walk when the root or length is zero (`0x4510b41`-`0x4510b58`). |
| Record: tag qword at `+0`, payload at `+8`. Jump table `0x7b1cac` has seven arms. Arms 0-3 send the payload to child = tag, through descriptors `0x6474048`, `0x6474070`, `0x6474020` and `0x6473fd0`. All four are thunks `jmp *0x64df538` → `0x14199b0` (one LE qword). The tag goes to child 4 (`0x3b83011`, `0x3b83024`). Arms 4-6 write only child 4 at branch `+0x60` | `0x3b82f15`-`0x3b82f2a` and each arm. Constructor `0x3b82eb0` allocates `0x78` bytes = 5 children of 24 bytes and sets length 5. |

These facts give the subtree that [RE-009-node115-rmp-locus-uar-root](../RE-009-node115-rmp-locus-uar-root/README.md) derived from the named checkpoint side:

| Relative path | Preimage |
| --- | --- |
| `[0]` | Address keys in visit order (present only for a nonempty map) |
| `[1,0,t]`, t = 0..3 | LE qword payloads of tag t, in visit order, present only if that tag occurs |
| `[1,0,4]` | LE qword tag of every record in visit order (the whole `[1,0]` branch is absent if no user has a record) |
| `[1,1]` | LE qword per-user set length, including zero |
| `[2]` | LE qword user count (stored `+0x18`) |

## Implementation and tests

New MIT Rust in `locus_uar.rs`. A child is unknown (`None`) unless every node it needs is supplied and consistent. The following are local fixture admission rules, not claims about the native visitor: a tag above 6, a duplicate record in one set, a node length or parent link that disagrees with its set, and a stored count that is not reached. An empty set does not read its root, as at `0x4510b4e`. The payload word of a unit record is not read.

`src/hl-node/tests/checkpoint_locus_uar.rs` (6 tests) builds expected trees from independent column streams and takes the field offset from the pinned `captures.tsv`. The tests cover:

- an empty map (count only);
- a wrapped ring of two users, one with records of three classes and one empty. The unit payload is ignored, and a payload change alters only its own stream;
- users without records, where the enum branch is absent and dangling roots of empty sets are not read;
- a height-1 set traversed in order, with records of a second user appended to the same streams;
- the tree-backed map form with separate key and value arrays;
- six corruptions (tag 7, a duplicate record, a missing node, a node length longer or shorter than the stored count, a nonempty set without a root) and a duplicate Address key. Each leaves only `[0.7] uaR` unknown.

`checkpoint_locus.rs` now expects seven known children on a zero image.

## Reproduce

From the repository root, on Linux x86-64 with Python 3.12, capstone 5.0.7, Rust 1.95.0 and the pinned target:

```sh
python3 -B research/work-items/RE-009-i11359-compact-locus-uar/verify.py --cargo
python3 -B research/work-items/RE-009-i11359-compact-locus-context/verify.py
```

`verify.py` rejects 21 of 21 mutation controls. These are 5 relocation rebindings, 6 instruction displacement edits (set parent, length and edge offsets, branch child 4, map value offset, tree key array), a swap of two jump-table entries, and 9 edits to the Rust constants and the shared tree layout. Output is in [offline.log](offline.log). This was static analysis only. No captured executable was run or emulated, and no network, chain data, key, signing or paid sync was involved.

## Results and limitations

- Locus children with readers: 7/16 (`ctx`, `chn`, `pdl`, `uaR`, `qus`, `hcm`, `pmu`), up from 6/16.
- Root slots still missing for any compact image: 2/59 (0 `locus`, 31 `hyper_evm`). `compute_state_root` still refuses, so no #115 root value is produced or claimed.
- The tests use synthetic compact images. No real #115 compact capture or raw ABCI reference tree is available, so real parity remains open.
- No byte-window registry change, and no progress gate is requested.

Next question: `vlt` (`+0xa18`, visitor `0x3c64570`). It shares constructor `0x3b83660` with `uaR` and may reuse the same map reader. After that comes `uac` (`+0x9b0`, visitor `0x46a5870`, a 72-byte indexed table with 232-byte rows and the 23-leaf activity record `0x3b83280`).
