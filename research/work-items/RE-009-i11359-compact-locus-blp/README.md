# RE-009 #11359: compact Locus `blp` under root slot 0 (child 8)

- Component ID: `abci`, hl-node #115 root inputs under #11359 (synchronization and validation with the real formats).
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`, 105,896,032 bytes, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: branch `claude/i11359` on origin/main, after [RE-009-i11359-compact-locus-ust](../RE-009-i11359-compact-locus-ust/README.md).
- Claim status: observation for the bindings below, re-derived from the ELF by `verify.py`. The Rust reader is independently authored. Slot 0, slot 31 and every root-level gate remain open.
- Scope included: the compact reader for Locus child 8 `blp` (Locus `+0x670`, 336 bytes) in `hl-node`. This covers all 22 raw children, the 88-byte record with its option and indexed table, the qword-keyed map at `+0x58` with its 176-byte values, and the Address map at `+0x88` with its 56-byte values and nested qword-keyed map. Maps are read in ring and tree forms.
- Scope excluded: the other four unread Locus children (`cls`, `scl`, `ftr`, `ctr`), slot 31, any #115 root value, checkpoint authentication, certificates and replay. Field names are not assigned. The named key list of `blp` is in [RE-010-node115-exchange-state-serializers](../RE-010-node115-exchange-state-serializers/README.md); its order differs from the raw visit order, and no name-to-offset binding is claimed here.

## What changed

- `src/hl-node/src/checkpoint_root/locus_blp.rs` (new) reads `blp` from the compact image and its borrowed allocations. `locus::children` fills child 8.
- `ring_maps::word_entries` (new, `pub(super)`) visits a map keyed by a qword. Ring rows hold the key at `+0` and the value at `+8`; tree nodes hold 8-byte key slots. `ring_maps::entries` keeps its behaviour: both call one `keyed` helper, which passes the key width to `trees::visit`.
- `ring_maps/trees.rs` gains the three tree layouts read by the new iterators (strides 80, 40 and 184) and takes the key slot width from the caller instead of a fixed 20.
- `src/hl-node/tests/checkpoint_locus_blp.rs` (new, 6 tests). `checkpoint_locus.rs` now expects twelve known children on a zero image.

For a zero compact image the report now ends:

```text
; locus missing 4/16 children [0.1] cls [0.2] scl [0.3] ftr [0.10] ctr
```

## Evidence

All addresses are ELF VAs. `verify.py` authenticates the target and re-runs the [Locus capture table verifier](../RE-009-node115-locus-context-root-captures/README.md). It then checks:

- 54 descriptors (size, visit, create) through relative relocations;
- 8 relocation slots, 13 thunks and 21 constructors (child counts);
- 2 static tag tuples;
- 38 instruction sites;
- 3 zero-sized visitors, which have identical bodies and write nothing;
- the child lists of 2 field loops and the lanes of 16 group visitors, read from their stack stores;
- 4 option visitors; the three that test a dword tag are twins after normalization;
- 3 map visitors with the shared [tracker traversal analyser](../RE-009-node115-tracker-map-traversal/README.md);
- 3 tree iterators: the node layout parsed from their instructions, the return-block slot arithmetic, and an executed run of each map's tree arm on synthetic node images (79 in-order runs each, 0 failures).

| Raw path under `[0,8]` | Compact input (blp offset) | Binary evidence |
| --- | --- | --- |
| (whole) | Locus `+0x670` | Captures row `0.8`: descriptor `0x6479498` (size 336, visit `0x37146b0`, create `0x37145d0`, 22 children). `0x37146b0` (FDE `..0x3714c6b`) requires a 22-child node (`0x37148f9`), stores 22 (field, descriptor) pairs at `[rsp+0x38+0x10k]`, creates each child on its first visit (`0x3714bd2`, `0x3714bdf`) and visits it (`0x3714bba`). The loop ends at `22*0x18` (`0x3714c05`). |
| `[0..3]`, `[6]`, `[19]` | bytes `+0x148..+0x14b`, `+0x14c`, `+0x14d` | `0x6465390` → `0x1419d40` (one stored byte). |
| `[4]`, `[5]`, `[7]` | qwords `+0x110`, `+0x118`, `+0x120` | `0x64652c8` → `0x14199b0`; `0x6468f98` → `0x459ca80` = `jmp *0x64df530` → `0x14199b0`. |
| `[10]`, `[11]` | `+0x130`, `+0x138` | `0x64679d8` → `0x1419900`, which appends the 8 stored bytes (`movsd`, `0x141992e`). |
| `[8]`, `[20]` | `+0x128`, `+0x140` | `0x47126a0`, `0x46f5490`: qword in child 0, then zero-sized descriptor `0x6484b28` (`0x41d6980`) in child 1. That child's leaf is created and stays empty, as in the [vlt packet](../RE-009-i11359-compact-locus-vlt/README.md). |
| `[13]`, `[14]`, `[15]`, `[17]`, `[18]` | 16-byte pairs at `+0xa8`, `+0xb8`, `+0xc8`, `+0xd8`, `+0xe8` | `0x46f4560` (child 0 = field `+8` via slot `0x64df530`, child 1 = field `+0` via slot `0x64df5d0` → `0x141b3c0`) and `0x4306170` (same order through `0x6482968` and `0x6484948`). `0x141b3c0` appends 8 stored bytes (`0x141b3ec`). |
| `[16]` | `+0xf8` | `0x4306a30`: qword `+0xf8`, then clock `+0x100` (`0x6482708`, the Context time descriptor). |
| `[9,0..2]` | 48 bytes at `+0x58` | `0x37162e0` → three-lane runner `0x41adc70`: byte `+0x80`, qword `+0x78` (`0x646a048`), map `+0x58` (`0x646a070` → `0x3c50680`). |
| `[9,2]` | qword map, rows `0xb8` | `0x3c50680`: stride `0xb8`, value `+8`, key `0x6476e40` (`0x4305810` = `jmp *0x64df538`, qword), value `0x6476e68` (size 176, `0x3715cd0`), count `0x6473ff8`; tree iterator `0x37ccd60`: parent `+0x790`, keys `+0x798+8i`, values `+0xb0i`, parent edge `+0x7f0`, length `+0x7f2`, edges `+0x7f8`. |
| `[9,2,1,0..9]` | 176-byte value | `0x3715cd0` (10-child loop, `0x3715dd0`, `0x3715f85`): clock `+0xa0`; qword-and-unit `+0x18`, `+0x20`, `+0x28` (`0x43c6a50`); nonzero options `+0x30`, `+0x38` (`0x4514270`); `+0x40` (`0x4305ba0`): two 32-byte `0x37b9500` records into child 0 and the stack constant 2 in child 1; `+0x80` (`0x44e9e90`): four qwords; `+0x10` qword-and-unit (`0x3f7a8b0`); `+0` dword-tag option with a qword payload (`0x45148f0`). `0x37b9500` (four lanes, `0x41ad9a0`): qword-and-unit `+0`, `+8`, `+0x10`, qword `+0x18`. |
| `[12,0]` | option `+0` | `0x37bb420` lane 0 → `0x4514d70`: `cmp dword ptr [rdi], 1`. Some passes `+8` to `0x648ee90` (`0x1603ec0` → `0x1419900`; its create `0x1603eb0` → `0x14196d0` makes a leaf). Tags come from the static tuples `0x648e5d8` (1) and `0x648e5e8` (0). |
| `[12,1]` | table `+0x10` (72 bytes) | `0x46a4150`, the `uac`/`ust` table family (constructor `0x46a0fb0`): count `+0x30` (`0x46a4161`), length `+0x10` (`0x46a4220`), rows `+8` (`0x46a4237`), stride `0x30` (`0x46a423b`, `0x46a4270`), value at row `+0` (`0x64933e0`, `0x35c40d0`), qword key at row `+0x28` (`0x46a4297`, `0x64933b8`). `0x35c40d0`: nonzero options `+0x10`, `+0x18`, then the dword-tag option `+0` with payload `0x46f5490` (qword and unit) at `+8`. |
| `[21]` | Address map `+0x88`, rows `0x50` | `0x3c5bab0`: stride `0x50`, value `+0x18`, key `0x6476bc0` (Address), value `0x6477660` (size 56, `0x37169c0`), count `0x6473ff8`; tree iterator `0x37c8120`: parent `+0`, keys `+0x270+20i`, values `+8+0x38i`, parent edge `+0x34c`, length `+0x34e`, edges `+0x350`. |
| `[21,1,0..1]` | 56-byte value | `0x37169c0`: `+0x20` (`0x4306a30`, qword and clock) in child 0, the qword map at `+0` (`0x646a2f0` → `0x3c68900`) in child 1. |
| `[21,1,1]` | nested qword map, rows `0x28` | `0x3c68900`: stride `0x28`, value `+8`, key `0x6476e40`, value `0x6477e58` (32 bytes, `0x4305c20`: two 16-byte `0x37ba1f0` records into child 0, constant 2 in child 1; `0x37ba1f0` = qword-and-unit `+0`, `+8`), count `0x6473ff8`; tree iterator `0x37c9030`: parent `+0x160`, keys `+0x168+8i`, values `+0x20i`, parent edge `+0x1c0`, length `+0x1c2`, edges `+0x1c8`. |

The runners `0x41ae280` (2 lanes), `0x41adc70` (3) and `0x41ad9a0` (4) apply every lane item to the same destination child. Every row of a table or map therefore writes into one shared value node. The nested map at `[21,1,1]` likewise accumulates keys, values and per-user counts across users. Each leaf column is one stream in visit order. Keys and values exist only once some row exists, the count always does. An option's payload column exists only once some record is Some. These runner semantics are taken from the earlier Locus packets and are not re-executed here.

## Implementation and tests

The Rust is new MIT code. It records each leaf by its raw path and assembles the tree from the paths. `blp` is unknown (`None`) when one of the following holds. These are local fixture admission rules, not claims about the native visitors:

- an option tag whose low dword is not 0 or 1;
- a table with a nonzero length and a null row pointer, a missing or short row buffer, or duplicate keys;
- a ring or tree map that `ring_maps` rejects, or duplicate map keys.

`src/hl-node/tests/checkpoint_locus_blp.rs` builds expected trees column by column from independently stated records. It takes the field offset from the pinned `captures.tsv` and the tree node layouts from this packet's iterator facts. The tests cover:

- the zero image;
- three pools, two table rows and three users (one with no slots), with wrapped rings; reversing every row order changes the tree;
- each map in tree form and with other ring geometry, all giving the same tree;
- option payload branches that are absent while every record is None;
- 12 unread bytes of blp, 2 of the pool value, 1 of a table row and 4 of a user row that leave the tree unchanged, and 27 read bytes that each change it;
- 12 corruptions, each of which leaves only `[0.8] blp` unknown.

## Reproduce

From the repository root, on Linux x86-64 with Python 3.12, capstone 5.0.7, Rust 1.95.0 and the pinned target:

```sh
python3 -B research/work-items/RE-009-i11359-compact-locus-blp/verify.py --cargo
```

`verify.py` rejects 37 of 37 mutation controls:

- 10 relocation rebindings;
- 11 instruction edits: a byte field, the pool field, both child counts, the table count word, key offset and stride, the pair order, a tree key base, a tree value width and the qword writer width;
- 16 edits to the Rust constants, call sequence, tree layouts, ring value offset and child wiring.

It also re-runs the earlier packets that share `ring_maps` unchanged: the `vlt`, `uaR` and `msc` verifiers pass with the new key-width parameter.

Output is in [offline.log](offline.log). This was static analysis and emulation of isolated functions only. No captured executable was run, and no network, chain data, key, signing or paid sync was involved.

## Results and limitations

- Locus children with readers: 12/16 (`ctx`, `ust`, `chn`, `pdl`, `uaR`, `blp`, `qus`, `uac`, `vlt`, `hcm`, `pmu`, `msc`), up from 11/16.
- Root slots still missing for any compact image: 2/59 (0 `locus`, 31 `hyper_evm`). `compute_state_root` still refuses, so no #115 root value is produced or claimed.
- The tests use synthetic compact images. No real #115 compact capture or raw ABCI reference tree is available, so real parity remains open.
- Whether the six `blp` bytes are Booleans is not established. The reader hashes the stored byte as the native writer does and does not restrict its value.
- No byte-window registry change, and no progress gate is requested.

Next question: `ftr` (Locus `+0x7d8`, 400 bytes, visitor `0x3d24e80`, 10 children). `cls` (a vector of 0x510-byte clearinghouses) and `scl` (0x5f0 bytes) are larger. `ctr` is left to the exchange lanes.
