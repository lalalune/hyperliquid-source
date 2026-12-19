# RE-009 #11359: compact Locus `ftr` under root slot 0 (child 3)

- Component ID: `abci`, hl-node #115 root inputs under #11359 (synchronization and validation with the real formats).
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`, 105,896,032 bytes, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: branch `claude/i11359` on origin/main, after [RE-009-i11359-compact-locus-blp](../RE-009-i11359-compact-locus-blp/README.md).
- Claim status: observation for the bindings below, re-derived from the ELF by `verify.py`. The runners, vectors, table, wrappers, leaf writers, date writer and the eight maps are also executed on synthetic inputs with `tools/x86_115.py`. The Rust reader is independently authored. Slot 0, slot 31 and every root-level gate remain open.
- Scope included: the compact reader for Locus child 3 `ftr` (Locus `+0x7d8`, 400 bytes) in `hl-node`. This covers all 10 raw children and everything below them: the 176-byte record with three vectors and an Address map, the Address set, the indexed table of 0x100-byte rows with its 224-byte record (three options, two maps), the Address map of 80-byte values with a String and a nested map of clocks, the String-keyed map, and the Address map of nested qword-keyed maps. Every map is read in ring and tree forms.
- Scope excluded: the other three unread Locus children (`cls`, `scl`, `ctr`), slot 31, any #115 root value, checkpoint authentication, certificates and replay. Field names are not assigned; the Rust identifiers (`book`, `record`, `named`, ...) are local labels, not recovered names.

## What changed

- `src/hl-node/src/checkpoint_root/locus_ftr.rs` (new) reads `ftr` from the compact image, its Address set nodes and its borrowed allocations. `locus::children` fills child 3.
- `ring_maps::slot_entries` (new, `pub(super)`) visits a map whose ring value offset and tree node slots are given by the caller. `entries` and `word_entries` keep their behaviour: they now call the same `general` helper with the stride-selected layout. `trees::visit_slots` (new) takes explicit slots; `trees::visit` keeps the stride table unchanged. Several `ftr` maps share a stride with earlier maps but not their tree layout (stride 0x20 with a 12-byte value, stride 0x30 with a String key, stride 0x38 with a qword key), so the stride table could not be extended.
- `src/hl-node/tests/checkpoint_locus_ftr.rs` (new, 7 tests). `checkpoint_locus.rs` now expects thirteen known children on a zero image.

For a zero compact image the report now ends:

```text
; locus missing 3/16 children [0.1] cls [0.2] scl [0.10] ctr
```

## Evidence

All addresses are ELF VAs. `verify.py` authenticates the target, re-runs the [Locus capture table verifier](../RE-009-node115-locus-context-root-captures/README.md) and the four earlier readers that share `ring_maps.rs` and `trees.rs` (`blp`, `vlt`, `uaR`, `msc`). It then checks:

- 62 descriptors (size, visit, create) through relative relocations;
- 9 relocation slots, 10 thunks and 24 constructors (child counts, including two one-child wrappers);
- 2 static tag tuples, 16 instruction sites, 2 zero-sized visitors;
- the field loop and the lanes of 14 group visitors, read from their stack stores;
- 4 option visitors: tag test, payload offset, payload descriptor and arm order.

It executes, with the shared interpreter:

- the six lane runners `0x41ae280` (2 lanes), `0x41adc70` (3), `0x41ad9a0` (4), `0x41ad070` (5), `0x41ade90` (6) and `0x41ae850` (8). Each runs on a node of placeholder children (`0x8000000000000001`) with fake descriptors. Lane k goes to child k. Its first item creates the child from its own descriptor and drops the placeholder (`0x41c70d0`). Every item is visited in order. A node with the wrong child count returns 3 without any call. Three of the runners are new; the other three were previously taken from the earlier Locus packets without execution.
- the vector visitors `0x3d67010`, `0x3d68390` and `0x3d66e80` (lengths 0, 1, 3): elements at `ptr + stride*i` go to lane 0, a stack copy of the stored length to lane 1 (`0x6479f20`, qword). Capacity is not read.
- the table `0x46a1ac0` (lengths 0, 2, 3): Address key at row `+0xe8` (`0x648f6f8`), record at row `+0` (`0x6493138`), stride `0x100`, and the count word at `+0x30` (`0x648f680`), not the length.
- the wrappers `0x37b95c0` and `0x3d26730`: they require a one-child node, create child 0 with the inner constructor (`0x3d66de0`; `0x3d5e820` through slot `0x64e7f98`), then run the inner visitor (`0x3d66e80`; `0x3d5e950` through `0x64e7f90`) on (field, child 0).
- the leaf writers: qword `0x14199b0` and binary64 `0x1419900` append 8 bytes, byte `0x1419d40` 1, Address `0x141b9b0` 20. The date writer `0x141bdb0` (thunk `0x150d550` → slot `0x64df5f8`) appends a 4-byte LE `i32`. On 306 packed dates it equals chrono's `num_days_from_ce` of `year << 13 | ordinal << 4 | flags`: year `packed >> 13` (arithmetic), ordinal bits 4..12, and years before 1 shifted by 400-year cycles of 146,097 days. Flipping the four flag bits never changes the output. The six dates used by the Rust tests are checked against this execution.
- the eight map visitors with the [tracker traversal emulator](../RE-009-node115-tracker-map-traversal/README.md). In ring form, the probe gives the stride, value offset and (key, value, count) descriptors. The slot order is then checked against the reference on 515 ring layouts per map. In tree form, the visitor runs its own iterator: node layout, slot fit and 79 in-order runs per map, plus a null root.

| Raw path under `[0,3]` | Compact input (ftr offset) | Binary evidence |
| --- | --- | --- |
| (whole) | Locus `+0x7d8` | Captures row `0.3`: descriptor `0x64793f8` (size 400, visit `0x3d24e80`, create `0x3d24e00`, 10 children). `0x3d24e80` requires a 10-child node (`0x3d24faa`), stores 10 (field, descriptor) pairs, creates each child on its first visit (`0x3d25132`, `0x3d2513f`) and visits it (`0x3d2511a`); the loop ends at `10*0x18` (`0x3d25165`). |
| `[0]` | 176 bytes at `+0` | `0x37163e0` → 8-lane runner `0x41ae850`: `+0x68` four binary64 (`0x6468f48` → `0x37ba2c0`); `+0` (`0x646a098` → `0x3714c90`: vector `+0` rows `0x30` and vector `+0x18` rows `0x10`); binary64 `+0x88`, `+0x90`; Address `+0x98`; map `+0x48`; wrapper `+0x30`; byte `+0xac`. |
| `[0,1,0,0]` | 48-byte vector row | `0x3714480` (3 lanes): qword-and-unit `+0x20` (`0x46f5490`), four binary64 `+0`, binary64 `+0x28`. |
| `[0,1,1,0]`, `[0,6,0,0]` | 16-byte vector rows | `0x3714150`, `0x3716710` (thunks `0x46f3230`, `0x3714c80` → `0x1419900`): binary64 `+0`, then `+8`. |
| `[0,5]` | map `+0x48` | `0x3c62ef0`: Address → binary64 (`0x64742b8`), stride `0x20`, value `+0x18`, iterator `0x37c7260`. |
| `[0,6]` | `+0x30` | `0x37b95c0`: one child, the vector `0x3d66e80` (rows `0x10`, element `0x6479f48`). |
| `[1]` | Address set `+0x158` | `0x6475a48` → `0x4511e20`, the `qus` descriptor; read by `address_sets::subtree`. |
| `[2]` | table `+0xb0` (72 bytes) | `0x46a1ac0` (see above); constructor `0x46a0fb0` (3 children). |
| `[2,1]` | 224-byte record | `0x3d223e0` → 5-lane runner `0x41ad070`: option `+0xc4`, option `+0`, map `+0x80`, date option `+0xc0`, map `+0xa0`. |
| `[2,1,0]` | `+0xc4` | `0x4514470`: `cmp byte ptr [rdi], 1`; Some → `inc rdi`, Address payload `0x648e538`. |
| `[2,1,1]` | `+0` | `0x4514070`: `cmp dword ptr [rdi], 1`; Some → `add rdi, 8`, payload `0x648eb48` (120 bytes, `0x3d25b30`, 4 lanes: four binary64 `+0`; binary64 `+0x20`; option `+0x28`; binary64 `+0x70`). |
| `[2,1,1,0,2]` | payload `+0x28` | `0x4513cf0`: `cmp dword ptr [rdi + 0x40], 0`; nonzero → payload at `+0` (`0x648ea58` → `0x3d1ead0`, 3 lanes: four binary64 `+0`, four `+0x20`, date `+0x40`). |
| `[2,1,2]` | map `+0x80` | `0x3c55190`: Address → qword (`0x6477228`), stride `0x20`, value `+0x18`, iterator `0x37c4430`. |
| `[2,1,3]` | `+0xc0` | `0x4514bf0`: `cmp dword ptr [rdi], 0`; nonzero → date payload at `+0` (`0x648ee18`). |
| `[2,1,4]` | map `+0xa0` | `0x3c66730`: qword → 48 bytes (`0x6477d68` → `0x3d268b0`, 6 lanes: qword `+0`, five qword-and-unit `+8..+0x28`), stride `0x38`, value `+8`, iterator `0x37c6220`. |
| `[3]` | map `+0xf8` | `0x3c61c30`: Address → 80 bytes (`0x6477a70` → `0x3d267c0`, 5 lanes: String `+0`, qword `+0x38`, map `+0x18`, qwords `+0x40`, `+0x48`), stride `0x68`, value `+0x18`, iterator `0x37c4200`. String: `0x141b610` → `0x141a8c0` with (`[+8]`, `[+0x10]`), the LE64 length then the bytes, as in the [vlt packet](../RE-009-i11359-compact-locus-vlt/README.md). |
| `[3,1,2]` | value `+0x18` | `0x3c4d970`: Address → `0x6476be8` (12 bytes, wrapper `0x3d26730` around the clock), stride `0x20`, value `+0x14`, iterator `0x37c6000`. |
| `[4]` | map `+0x118` | `0x3c58da0`: String key (24-byte header) → Address, stride `0x30`, value `+0x18`, iterator `0x37ca8e0`. |
| `[5]`, `[6]`, `[7]` | `+0x170`, `+0x178`, `+0x180` | qword `0x6477048`; qword-and-unit `0x47126a0`, `0x46f5490`. |
| `[8]` | map `+0x138` | `0x3d2b090` = `jmp 0x3c59160`: Address → 32 bytes (`0x64759f8`), stride `0x38`, value `+0x18`, iterator `0x37c3db0`. The value is the map `0x3c6a340`: qword → qword-and-unit (`0x6476f58`), stride `0x10`, value `+8`, iterator `0x37c3750`. |
| `[9]` | `+0x188` | byte `0x6474380`. |

Every row of a table, vector or map writes into the same destination child, so each leaf column is one stream in visit order. Nested maps (`[2,1,2]`, `[2,1,4]`, `[3,1,2]`, `[8,1]`) accumulate keys, values and per-record counts across the outer rows. Keys and values exist only once some row exists; the count and a vector length always do. An option's payload column exists only once some record is Some.

## Implementation and tests

The Rust is new MIT code. It records each leaf by its raw path and assembles the tree from the paths; the Address set subtree is inserted at index 1. `ftr` is unknown (`None`) when one of the following holds. These are local fixture admission rules, not claims about the native visitors:

- a byte or dword option tag other than 0 or 1 (natively any other value is None);
- a vector or table with a nonzero length and a null pointer, or a missing or short buffer; duplicate table keys;
- a String with a missing buffer or invalid UTF-8, or two `[4]` keys with equal bytes;
- a ring or tree map that `ring_maps` rejects, duplicate map keys, or an Address set that `address_sets` rejects.

`src/hl-node/tests/checkpoint_locus_ftr.rs` builds expected trees column by column from independently stated records. It takes the field offset from the pinned `captures.tsv`, the node layouts from this packet's iterator facts and the day numbers from this packet's execution of `0x141bdb0`. The tests cover:

- the zero image;
- four table rows, three named values, three String keys and three nested maps, with wrapped rings; reversing every row order changes the tree;
- every map in tree form and with two other ring geometries, all giving the same tree;
- option payload branches that are absent while every record is None;
- the six executed date values through the date option;
- 19 unread bytes (pads, vector and table capacities, table words `+0x18..+0x30`, a None payload, date flag bits) that leave the tree unchanged, and 34 read bytes that each change it;
- 15 corruptions, each of which leaves only `[0.3] ftr` unknown.

## Reproduce

From the repository root, on Linux x86-64 with Python 3.12, capstone 5.0.7, Rust 1.95.0 and the pinned target:

```sh
python3 -B research/work-items/RE-009-i11359-compact-locus-ftr/verify.py --cargo
```

`verify.py` rejects 32 of 32 mutation controls:

- 10 relocation rebindings;
- 5 instruction edits: the Address set field, the child count, the byte-option field, the wrapper arity, the byte tag value;
- 2 executed edits: the table stride (`add rbp, 0xf0`) and the date ordinal mask (`and ecx, 0xff`);
- 15 edits to the Rust constants, map slots, call wiring, date formula, a test date vector and child wiring.

Output is in [offline.log](offline.log). This was static analysis and interpretation of isolated functions only. No captured executable was run, and no network, chain data, key, signing or paid sync was involved.

## Results and limitations

- Locus children with readers: 13/16 (`ctx`, `ftr`, `ust`, `chn`, `pdl`, `uaR`, `blp`, `qus`, `uac`, `vlt`, `hcm`, `pmu`, `msc`), up from 12/16.
- Root slots still missing for any compact image: 2/59 (0 `locus`, 31 `hyper_evm`). `compute_state_root` still refuses, so no #115 root value is produced or claimed.
- The tests use synthetic compact images. No real #115 compact capture or raw ABCI reference tree is available, so real parity remains open.
- `0x141a8c0` (String bytes) is not re-executed here; its length-prefix behaviour is taken from the vlt packet.
- No byte-window registry change, and no progress gate is requested.

Next question: `cls` (Locus `+0x7c0`, a vector of 0x510-byte clearinghouses, visitor `0x43cfeb0`) and `scl` (`+0x80`, 0x5f0 bytes, `0x3bca370`). `ctr` is left to the exchange lanes.
