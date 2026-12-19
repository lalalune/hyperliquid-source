# RE-009 #11359: compact Locus `ust` under root slot 0 (child 4)

- Component ID: `abci`, hl-node #115 root inputs under #11359 (synchronization and validation with the real formats).
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`, 105,896,032 bytes, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: branch `claude/i11359` on origin/main, after [RE-009-i11359-compact-locus-uac](../RE-009-i11359-compact-locus-uac/README.md).
- Claim status: observation for the bindings below, re-derived from the ELF by `verify.py`. The Rust reader is independently authored. Slot 0, slot 31 and every root-level gate remain open.
- Scope included: the compact reader for Locus child 4 `ust` (Locus `+0x968`, 72 bytes) in `hl-node`. This covers the dense row table, the 20-byte Address key and the 64-byte value with its ten children.
- Scope excluded: the other five unread Locus children (`cls`, `scl`, `ftr`, `blp`, `ctr`), slot 31, any #115 root value, checkpoint authentication, certificates and replay. Field names are not assigned. The [named row packet](../RE-001-node115-l1-ust-row/README.md) covers the named side.

## What changed

- `src/hl-node/src/checkpoint_root/locus_ust.rs` (new) reads `ust` from the compact image and its row buffer. `locus::children` fills child 4.
- `src/hl-node/tests/checkpoint_locus_ust.rs` (new, 5 tests). `checkpoint_locus.rs` now expects eleven known children on a zero image.

For a zero compact image the report now ends:

```text
; locus missing 5/16 children [0.1] cls [0.2] scl [0.3] ftr [0.8] blp [0.10] ctr
```

## Evidence

All addresses are ELF VAs. `verify.py` authenticates the target and re-runs the [Locus capture table verifier](../RE-009-node115-locus-context-root-captures/README.md). It then checks:

- 13 descriptors (size, visit, create);
- 5 relocation slots and 3 thunks;
- 2 static tag tuples;
- 56 instruction sites;
- the ten value children, read from stack stores;
- the five enum arms;
- one normalized twin comparison.

| Raw path under `[0,4]` | Compact input | Binary evidence |
| --- | --- | --- |
| (whole) | Locus `+0x968` | Captures row `0.4`: descriptor `0x6479420` (size 72, visit `0x46a4900`, create `0x46a0fb0`, the `uac` constructor). |
| `[0]`, `[1]`, `[2]` | table | `0x46a4900` (FDE `0x46a4900..0x46a4b8f`) is `0x46a5870` (`uac`) with other row geometry. It reads the count word `+0x30` (`0x46a4911`), the length `+0x10` (`0x46a49d0`) and the rows `+0x8` (`0x46a49e7`). The stride is `0x60` (`shl rcx, 5` and `lea rbp, [rcx + rcx*2]`; `add r13, 0x60`). The key is at row `+0x48` (`add r13, 0x48`), with descriptor `0x648f6f8` (Address). The value is at row `+0x8` (`lea rax, [r13 - 0x40]`), with descriptor `0x6493458` (size 64, visit `0x4307310`). The count goes through `0x648f680`, and the runner is `0x41adc70` (`0x46a4aea`). The runner's sites are the ones in the `uac` packet. |
| `[1,0..9]` | 64-byte value | `0x4307310` requires a 10-child node (`0x430740a`). It walks tuples from `[rsp+0x38]` and children in steps of `0x18` up to `0xf0`, creating each child on its first visit (`0x4307592`, `0x430759f`). In visit order: `+0` (`0x64839e0` → `0x44e99f0` = `jmp *0x64df530` → `0x14199b0`); `+8` (`0x6482968`, `0x14199b0`); `+0x10` and `+0x18` (`0x6484a60` → `0x459ca40` = `jmp *0x64df4d8` → `0x14199b0`); `+0x30` clock (`0x6482708`, the Context `time` descriptor); `+0x20` (`0x6482968`); `+0x3e` byte (`0x64828a0` → `0x1419d40`); `+0x28` (`0x6482968`); `+0x3c` enum; `+0x3d` option. |
| `[1,8,0]` | enum byte `+0x3c` | `0x6483a08` → `0x3bcca10`. It reads the byte (`movzx`), dispatches through jump table `0x7b1ea8`, and has five arms inside its FDE. Arm i stores LE64 i (`0x3bcca28`, `0x3bccb75`, `0x3bccad2`, `0x3bccb27`, `0x3bcca7d`). It writes into child 0 through slot `0x64df538` (`0x14199b0`). Table entry 5 points outside the function. Constructor `0x3d1dbd0` allocates one child. |
| `[1,9]` | option byte `+0x3d` | `0x6484a88` → `0x4513b70`, constructor `0x4512870` (two children). Byte 2 (`0x4513b77`) is None: an empty payload group and the static tuple `0x648e5e8`, which holds the constant 0 at `0x459348` with qword descriptor `0x648e1f0`. Any other byte is Some: the payload group `[(value, 0x648e9e0)]` and tuple `0x648e5d8`, which holds the constant 1 at `0x459280`. Both groups go to `0x41ae280` (arity 2). So child 1 streams LE64 1 or 0, and child 0 exists only once some row is Some. |
| `[1,9,0,0]` | Some payload | `0x648e9e0` → `0x41f9590`, constructor `0x41f91c0` (one child). After normalization its body equals the `vlt` status writer `0x43d1450` (57 instructions): `cmp byte ptr [rdi], 1` writes LE64 1, otherwise 0. |

Every row writes into the same destinations. Each leaf column is therefore one stream in dense index order, as for `uac`.

## Implementation and tests

The Rust is new MIT code. `ust` is unknown (`None`) when the table is not consistent. These are local fixture admission rules, not claims about the native visitors:

- a nonzero length with a null row pointer;
- a row buffer that is missing or too short;
- a duplicate key;
- a stored byte at `+0x3e` above 1;
- an enum byte above 4;
- an option byte above 2.

`src/hl-node/tests/checkpoint_locus_ust.rs` builds expected trees column by column from independently stated rows. It takes the field offset from the pinned `captures.tsv`. The tests cover:

- an empty table and the zero image (count only);
- three rows, where reversing the dense order changes the tree;
- the option payload branch, which is absent while every row is None and appears with one `Some(false)`;
- a count word (9) that differs from the length;
- 6 unread table words and 5 unread row bytes (hash word, value `+0x3f`, padding), and 13 read bytes that each change the tree;
- eight corruptions, each of which leaves only `[0.4] ust` unknown.

## Reproduce

From the repository root, on Linux x86-64 with Python 3.12, capstone 5.0.7, Rust 1.95.0 and the pinned target:

```sh
python3 -B research/work-items/RE-009-i11359-compact-locus-ust/verify.py --cargo
```

`verify.py` rejects 30 of 30 mutation controls:

- 8 relocation rebindings;
- 10 instruction edits: the count word, the key and value offsets, the stride, the clock and byte fields, the child count, the None byte, an enum arm and the payload compare;
- 12 edits to the Rust constants, the column order, the option arms and the child wiring.

Output is in [offline.log](offline.log). This was static analysis only. No captured executable was run, and no network, chain data, key, signing or paid sync was involved.

## Results and limitations

- Locus children with readers: 11/16 (`ctx`, `ust`, `chn`, `pdl`, `uaR`, `qus`, `uac`, `vlt`, `hcm`, `pmu`, `msc`), up from 10/16.
- Root slots still missing for any compact image: 2/59 (0 `locus`, 31 `hyper_evm`). `compute_state_root` still refuses, so no #115 root value is produced or claimed.
- The tests use synthetic compact images. No real #115 compact capture or raw ABCI reference tree is available, so real parity remains open.
- No byte-window registry change, and no progress gate is requested.

Next question: `blp` (Locus `+0x670`, visitor `0x37146b0`) or `cls` (`+0x7c0`, `0x43cfeb0`).
