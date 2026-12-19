# RE-009 #11359: compact Locus `uac` under root slot 0 (child 11)

- Component ID: `abci`, hl-node #115 root inputs under #11359 (synchronization and validation with the real formats).
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`, 105,896,032 bytes, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: branch `claude/i11359` on origin/main, after [RE-009-i11359-compact-locus-vlt](../RE-009-i11359-compact-locus-vlt/README.md).
- Claim status: observation for the bindings below, re-derived from the ELF by `verify.py`. The layout names in the "Inference" paragraph are inferences. The Rust reader is independently authored. Slot 0, slot 31 and every root-level gate remain open.
- Scope included: the compact reader for Locus child 11 `uac` (Locus `+0x9b0`, 72 bytes) in `hl-node`. This covers the dense row table, the 20-byte Address key, the 200-byte activity record with its nine children (23 leaves), and the separately stored count word.
- Scope excluded: the other six unread Locus children (`cls`, `scl`, `ftr`, `ust`, `blp`, `ctr`), slot 31, any #115 root value, checkpoint authentication, certificates and replay.

## What changed

- `src/hl-node/src/checkpoint_root/locus_uac.rs` (new) reads `uac` from the compact image and its row buffer. `locus::children` fills child 11.
- `src/hl-node/tests/checkpoint_locus_uac.rs` (new, 5 tests). `checkpoint_locus.rs` now expects ten known children on a zero image.

For a zero compact image the report now ends:

```text
; locus missing 6/16 children [0.1] cls [0.2] scl [0.3] ftr [0.4] ust [0.8] blp [0.10] ctr
```

## Evidence

All addresses are ELF VAs. `verify.py` authenticates the target and re-runs the [Locus capture table verifier](../RE-009-node115-locus-context-root-captures/README.md). It then checks 9 descriptors (size, visit, create), 1 relocation slot, 1 thunk, 24 instruction sites in the FDE-bounded bodies of `0x46a5870` and `0x41adc70`, the arity checks of 4 runners, and the singleton group lists of 3 record visitors read from their stack stores.

| Raw path under `[0,11]` | Field | Compact input | Binary evidence |
| --- | --- | --- | --- |
| (whole) | `uac` | Locus `+0x9b0` | Captures row `0.11`: descriptor `0x64794e8` (size 72, visit `0x46a5870`, create `0x46a0fb0`). |
| `[0]` | Address stream | row `+0xd0`, 20 bytes | `0x46a5870` (FDE `0x46a5870..0x46a5b08`, 161 instructions) loads the row pointer from `+0x8` (`0x46a5957`) and the dense length from `+0x10` (`0x46a5940`). It walks `len * 0xe8` bytes (`imul rbp, rcx, 0xe8` at `0x46a595b`, `add r13, 0xe8` at `0x46a5990`) in index order. Each row pushes (`row + 0xd0`, `0x648f6f8`) to the key list (`0x46a59bd`, `0x46a59d0`, `0x46a59d4`). `0x648f6f8` has size 20 and visit `0x41f8050` = `jmp *0x64df600` → `0x141b9b0`, the 20-byte writer. |
| `[1]` | record columns | row `+0`, 200 bytes | The same loop pushes (`row`, `0x6493520`) to the value list (`0x46a598c`, `0x46a5997`). `0x6493520` has size 200 and visit `0x3b83280`. Nothing is skipped: no row is tested before both pushes. |
| `[2]` | count | table `+0x30` | `0x46a5881` loads `+0x30`. The visitor uses it as the capacity of both lists, copies it to the stack (`0x46a5a16`), and passes it with descriptor `0x648f680` (size 8, `0x14199b0`, LE64) as the third group. The dense length at `+0x10` sets the key and value list lengths instead (`0x46a5a36`, `0x46a5a40`). |
| runner | three children | | `0x46a5a63` calls `0x41adc70`, the runner the ring-map visitors use (for example `vlt`'s `0x3c64870`). It requires a 3-child node (`0x41adc99`). It visits keys into child 0, values into child 1 (`lea rbx, [rax + 0x18]` at `0x41adcd8`) and the count into child 2 (`add qword ptr [rsp + 8], 0x30` at `0x41add54`). Each child is created on its first visit (sentinel compare at `0x41add26`, create call at `0x41add34`), so an empty table leaves children 0 and 1 absent. |
| `[1,0..3]` | four qwords | record `+0x30`, `+0x38`, `+0x40`, `+0x48` | `0x3b83280` builds nine singleton groups at `[rsp+0x98+0x10*i]` and calls `0x41ad3c0`, which requires a 9-child node (`0x41ad3ec`). Groups 0-3 use descriptor `0x6473ff8` (8 bytes, `0x14199b0`). |
| `[1,4..6]` | three five-qword groups | record `+0x50`, `+0x78`, `+0xa0` | Descriptor `0x6474178` (size 40, visit `0x3b83490`). `0x3b83490` passes `+0`, `+8`, `+0x10`, `+0x18`, `+0x20` with `0x6473ff8` to `0x41ad070`, which requires 5 children (`0x41ad099`). |
| `[1,7..8]` | two (qword, clock) pairs | record `+0`, `+0x18` | Descriptor `0x64741a0` (size 24, visit `0x4306a30`). `0x4306a30` passes `+0` with `0x6482968` (8 bytes, `0x14199b0`) and `+8` with `0x6482708` to `0x41ae280`, which requires 2 children (`0x41ae2a9`). `0x6482708` (size 12, visit `0x3d5e950`) is the Context `time` descriptor, captures row `0.0.5`. |

The record visitor is the one that [RE-009-node115-rmp-locus-ctr-ac-root](../RE-009-node115-rmp-locus-ctr-ac-root/README.md) binds for the single `ctr.ac` record. The [named uac packet](../RE-009-node115-rmp-locus-uac-root/README.md) gives the same row geometry and the separate count. It also gives named field names (`p`, `m`, `l`, `L`, `M`, `b`, `c`, `s`, `t`). The hash layout does not depend on those names.

Every row writes into the same three destinations. Each of the 23 leaves is therefore one stream across rows in dense index order, as for `uaR` and `vlt`.

Inference, not used by the reader: the 72-byte table matches an `IndexMap` core. The entries `Vec` is at `+0` (capacity), `+0x8` and `+0x10`, and the index table is at `+0x18`, with its item count at `+0x30`. The 232-byte row would then be a bucket: value at `+0`, hash at `+0xc8`, key at `+0xd0`. The [fresh-count packet](../RE-009-node115-rmp-locus-uac-fresh-count/README.md) shows that the restore path increments the `+0x30` count and the dense length together. The reader does not assume they are equal: it hashes the stored `+0x30` word as the visitor does.

## Implementation and tests

The Rust is new MIT code. `uac` is unknown (`None`) when the table is not consistent. These are local fixture admission rules, not claims about the native visitor:

- a nonzero length with a null row pointer;
- a row buffer that is missing or shorter than `len * 0xe8`;
- a duplicate Address key.

`src/hl-node/tests/checkpoint_locus_uac.rs` builds expected trees column by column from independently stated activity records. It takes the field offset from the pinned `captures.tsv`. The tests cover:

- an empty table (count only), including the zero compact image;
- three rows across all 23 leaves. Reversing the dense order changes the tree;
- a count word (9) different from the dense length (2): only `[2]` changes;
- 6 unread table words and 6 unread row bytes that leave the tree unchanged, and 13 read row bytes that each change it;
- five corruptions, each of which leaves only `[0.11] uac` unknown.

## Reproduce

From the repository root, on Linux x86-64 with Python 3.12, capstone 5.0.7, Rust 1.95.0 and the pinned target:

```sh
python3 -B research/work-items/RE-009-i11359-compact-locus-uac/verify.py --cargo
```

`verify.py` rejects 27 of 27 mutation controls:

- 7 relocation rebindings;
- 10 instruction edits: the count word, the dense length, the row stride, the key offset, a group field, the second stamp, the stamp clock, a group member, the record runner arity and the runner's count child;
- 10 edits to the Rust constants, the column order and the child wiring.

Output is in [offline.log](offline.log). This was static analysis only. No captured executable was run, and no network, chain data, key, signing or paid sync was involved.

## Results and limitations

- Locus children with readers: 10/16 (`ctx`, `chn`, `pdl`, `uaR`, `qus`, `uac`, `vlt`, `hcm`, `pmu`, `msc`), up from 9/16.
- Root slots still missing for any compact image: 2/59 (0 `locus`, 31 `hyper_evm`). `compute_state_root` still refuses, so no #115 root value is produced or claimed.
- The tests use synthetic compact images. No real #115 compact capture or raw ABCI reference tree is available, so real parity remains open.
- The per-child accumulation of runners `0x41ad3c0`, `0x41ad070` and `0x41ae280` is taken from their arity checks and from the packets cited above. Their loop bodies are not re-executed here.
- No byte-window registry change, and no progress gate is requested.

Next question: `ust` (Locus child 4) or `blp` (child 8). Read their visitors from captures rows `0.4` and `0.8` and bind their compact layouts.
