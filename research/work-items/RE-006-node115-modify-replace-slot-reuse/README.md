# RE-006: #115 modify re-placement: the book step's journal reaches the shared insert, which pushes its record before taking the slab free head

- Component ID: `orderbook` (issue #3915, RE-006 book transitions).
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: analysis base `524f4b8e6` (origin/main). No upstream source
  exists; independent static analysis only. Continues `RE-006-node115-modify-cancel-replace`, whose
  verifier this one adapts.
- Claim status: **observation** for decoded instructions, call edges, CFG walks, reaching
  definitions, RSP-depth censuses, dominators, CFG regions and the call-graph reachability scan.
  **Inference** for role names ("journal", "slab", "free head", "list A/B"), marked where used.
  Unresolved items are listed at the end.
- Scope included: arm X of the modify copy `0x555d440` from the removal's unlink (`0x58e3174`) to
  the shared insert's free-head load (`0x58df53b`): the journal hand-off through
  `0x559c760 → 0x58fc770 → 0x5901dd0 → 0x5911890 → 0x58df360`, the free-list push and pop, and every
  call site on the code between them.
- Scope excluded: arm Y and the twin/CGU-A copies; callee internals other than those named; the
  meaning of the guarded counts; runtime behaviour; Rust changes. No progress gate changes.

## Reproduce

```sh
python3 research/work-items/RE-006-node115-modify-replace-slot-reuse/verify.py
(cd research/work-items/RE-006-node115-modify-replace-slot-reuse && sha256sum -c MANIFEST.sha256)
make verify
```

Python 3.12.3, Capstone 5.0.7 (required exactly) and NumPy 2.3.5 (required for the reachability
scan). A run takes about 10 s. `verify.py` authenticates the whole-file SHA-256, reads eh_frame
through `tools/fde_extents.py`, re-derives every record and requires `verification.json` to equal
its summary byte for byte (`--write` regenerates it). Nothing from the target is executed.

## Evidence

Coordinates are ELF virtual addresses. `records.json` holds 11 FDE identities, 14 direct calls, 46
instruction facts, 5 caller censuses, 6 walks, 13 reaching-definition rows, 1 import load, 1
frame-slot census, 2 incoming-slot censuses, 2 dominator rows, 9 CFG regions with a whole-`.text`
reachability summary, 4 guards and 17 corruption controls.

### (a) Placement journal

The journal that receives the insert record is not the modify's removal journal. That one is
consumed at `0x555dd26`, before placement (previous packet). The book step `0x559c760`, which the
placement `0x5593810` calls at `0x55939de`, `0x5593a37` and `0x5593bcc`, builds a fresh one:

1. **Book step `0x559c760`.** `Vec{cap 0, ptr 8, len 0}` is stored at `[rsp+0x10]`
   (`0x559c81d`, `0x559c826`, `0x559c82f`). Its address (`lea rax, [rsp+0x10]`, `0x559c8d8`) goes to
   the outgoing stack argument `[rsp]` (`0x559c8dd`), and `0x58fc770` is called at `0x559c901`.
   Two walks show that neither the Vec nor the argument is written before the call. The only
   pointer below the Vec is the journal address itself (reviewed).
2. **Prepare `0x58fc770`** (6 pushes, `sub rsp, 0x6c8`). The stack argument is `[rsp+0x700]` at
   the post-prologue depth. A reaching row and a walk carry it through
   `mov rax, [rsp+0x700]` / `mov [rsp], rax` (`0x58fcdaa`, `0x58fcdb2`) to the insert_order call at
   `0x58fcdce`.
3. **insert_order `0x5901dd0`** (6 pushes, `sub rsp, 0xe98`). The argument is `[rsp+0xed0]`.
   `mov rcx, [rsp+0xed0]` (`0x5903fa3`) feeds ring append `0x5911890` at `0x5903fab` (walk). The
   post-match removals load the same slot into R8 (`0x5903a89`, `0x5903b84`), so their kind-3
   records go to the same journal.
4. **Ring append `0x5911890`.** RCX is spilled to `[rsp+0x20]` at `0x59118c0`. The slot's frame
   census has one writer and one reviewed low pointer (`lea rdx, [rsp+7]` at `0x5911afe`, on a
   panic path that ends in `ud2`). `cmp dword [r12+0xd8], 1` (`0x591192e`) and
   `jne 0x5911998` (`0x5911937`) split the body into two arms. Two guard rows show that each
   shared-insert call lies on one arm only: cutting the fallthrough removes `0x5911a3f`, and
   cutting the taken edge removes `0x59119d1`. Both arms pass the journal:
   - **`!= 1` arm.** A slot reaching row shows the spill is the only definition on every path to
     `sub rsp, 8` (`0x59119b5`). A walk then protects `[rsp+0x28]` and RCX from
     `mov rcx, [rsp+0x28]` (`0x59119c4`) to the call `0x59119d1`; `push 0` (`0x59119cf`) comes
     after the reload.
   - **`== 1` arm** (added for review finding 1). This arm has no `sub rsp, 8`. A slot reaching
     row shows the spill is the only definition of `[rsp+0x20]` on every path to
     `mov rcx, [rsp+0x20]` (`0x5911a2e`). A walk protects RCX from there to the call `0x5911a3f`;
     the two pushes (`0x5911a39`, `0x5911a3b`) come after the reload.

   Register reaching rows at both calls give `0x59119c4` and `0x5911a2e` as the only RCX
   definitions on every path.
5. **Shared insert `0x58df360`.** RCX (`entry`) is copied to R13 at `0x58df377`. R13 is the only
   definition at the length load, the buffer load and the length store. The record is built at
   `[rsp+0x40]` with kind 2 (`0x58df4c3`). The insert then:
   - loads the length (`0x58df4cc`) and grows the Vec when it equals the capacity;
   - computes `dest = [r13+8] + 0x2b8*len` (`0x58df4df`/`0x58df4e6`);
   - copies `0x2b8` bytes through R12, which is `mov r12, [rip→0x64df508]` (GLOB_DAT `memcpy`) on
     every path to both `call r12` (`0x58df4fb`, `0x58df538`);
   - stores `len+1` (`0x58df501`).

   Dominator rows show that every path from the entry to the free-head load `0x58df53b` passes
   through the record copy `0x58df4fb` and the length store `0x58df501`.

**Incoming-slot censuses.** For `0x58fc770` and `0x5901dd0`, RSP depth is propagated from the
FDE entry over the switch-aware CFG. Pushes, pops and `sub`/`add rsp` are modelled, and merges must
agree. Each RSP-based write is placed by its depth:

- No write overlaps the incoming argument (entry offset 8).
- No RSP-based pointer is at or above the frame top (entry − 0x30).
- No call is made away from the post-prologue depth, and there are no string instructions.

Blocks the graph does not reach are landing pads: 13 in `0x58fc770` and 37 in `0x5901dd0`. They
are seeded at the post-prologue depth. That is the depth of every call in these bodies, and so
of every unwind entry. Every load of the slot is at that depth:

- `0x58fcdaa`, `0x58fd332`, `0x58fd59e`, `0x58fdf38` in `0x58fc770`;
- `0x59031e5`, `0x5903a89`, `0x5903add`, `0x5903b84`, `0x5903fa3`, `0x59042b8`, `0x59045db`,
  `0x5904cf5`, `0x5904de8`, `0x5904ff6`, `0x5905541` in `0x5901dd0`.

### (b) Free list and the code between unlink and insert

- **Push (unlink `0x58dff20`).** `mov qword [r13], 2` (vacant tag, `0x58dff9b`), `mov [r13+8], r12`
  (`0x58dffa3`), count store `0x58dffb3`, `mov [rbx+0x20], r14` (free head, `0x58dffb7`).
- **Pop (shared insert, slab R14 = RDI from entry).** The head is loaded with
  `mov r13, [r14+0x20]` at `0x58df53b`, then compared with the entries length (`0x58df544`,
  `0x58df55e`):
  - If they are equal, the entry is appended and length = head = old head + 1 (`0x58df5a6`,
    `0x58df5aa`, `0x58df5ae`).
  - Otherwise the entry at the head must carry tag 2 (`0x58df620`; else the `slab.rs:78:21`
    panic). Its `+8` becomes the new head (`0x58df62d`, `0x58df631`), and the 0x110-byte order is
    copied into it.

  The inserted order therefore takes the current free head.
- **Regions.** Nine CFG regions cover the code from the unlink's head store to the head load.
  Each region holds the blocks on some path between its bounds:

  | Region | FDE | Blocks | Call sites | Sites reaching a slab mutator |
  | --- | --- | --- | --- | --- |
  | unlink tail after `0x58dffbb` → returns | `0x58dff20` | 25 | 5 | none |
  | removal tail after `0x58e3179` → returns | `0x58e2a80` | 18 | 17 | none |
  | modify `0x555dce5` → placement call `0x555df7a` | `0x555d440` | 5 | 2 | none |
  | placement entry → three book-step calls | `0x5593810` | 21 | 11 | none |
  | book step entry → `0x559c901` | `0x559c760` | 3 | 1 | none |
  | prepare entry → `0x58fcdce` | `0x58fc770` | 22 | 2 | none |
  | insert_order entry → `0x5903fab` | `0x5901dd0` | 178 | 65 | `0x5903a91`, `0x5903b04`, `0x5903b8c` |
  | ring append entry → `0x59119d1`/`0x5911a3f` | `0x5911890` | 7 | 7 | none |
  | shared insert entry → `0x58df53b` | `0x58df360` | 11 | 4 | none |

  The sinks are the eight known slab-entry mutators: the unlink twins `0x58dff20`/`0x58dfbc0`, the
  shared-insert twins `0x58df360`/`0x58df790`, and the CGU-A bodies `0x23ce3e0`, `0x23d0600`,
  `0x23cd2d0` and `0x23cd700`. 630 functions reach a sink through edges from a whole-`.text`
  scan: E8/E9 rel32, 0F 8x rel32, EB/7x rel8 and FF 15/FF 25 slots with an `R_X86_64_RELATIVE`
  addend at an FDE start. Every import-slot call in the regions goes through `0x64df508`
  (`memcpy`), and the only register calls are the two `call r12` above.
- **Guards.** The three reaching sites are the post-match removals, with these chains:
  - `0x5903a91` → `0x58e2a80` → `0x58dff20`;
  - `0x5903b04` → `0x58f6080` → `0x58e0280` → `0x58e2a80` → `0x58dff20`;
  - `0x5903b8c` → `0x58e0280` → … .

  Cutting the edge `0x5903a47 → 0x5903a4d` (`test r13, r13; je`, R13 = `[rsp+0x5e8]` loaded at
  `0x5903a3c`) makes list A (`0x5903a91`, `0x5903b04`) unreachable from the entry. Cutting
  `0x5903b50 → 0x5903b52` (`test r15, r15; je`) does the same for list B (`0x5903b8c`).

**Answer to the bounded question.** Within direct and relocated-slot call edges, the only slab
mutators reachable between the unlink at `0x58e3174` and the head load at `0x58df53b` are list A
(`0x5903a91`, `0x5903b04`, guard `0x5903a47`) and list B (`0x5903b8c`, guard `0x5903b50`). When
neither list runs, the head that the shared insert pops is still the index the modify's unlink
pushed. If both touch the same slab, the re-placed order reuses the freed slot; otherwise it
takes the most recently freed slot (LIFO).

## Implementation and comparison

No Rust change. `src/node115-orderbook` models modify as cancel then insert and does not track
slab indices, so slot reuse is not yet comparable. The kind-3 record field `+0x28` (`[book+0x110]`,
see unresolved) must be identified before `LevelDiffEvent::OrderRemoved` is changed.

## Results and limitations

`verification.json` records the result. All facts pass, and each of the 17 corruption controls is
rejected by its expected family:

- stores to either incoming slot and a pointer to `rsp+0x700` are rejected by `incoming`;
- overwrites of the journal argument and the Vec are rejected by `paths`;
- a journal-register clobber and a second spill write are rejected by `reaching`;
- skipping the journal push is rejected by `dominators`;
- a consumer call retargeted to the removal is rejected by `regions`;
- an inverted list A guard is rejected by `guards`;
- another GOT slot loaded as `memcpy` is rejected by `import_calls`;
- the ring append calling the `0x2c8` insert is rejected by `calls`;
- an unlink head store to `+0x18` is rejected by `insns`;
- on the `== 1` arm, reloading `[rsp+0x18]` as the journal (`0x5911a32` `20`→`18`) is rejected by
  `insns`. A journal-register clobber at `0x5911a33` is rejected by `paths`, and a second spill
  write at `0x5911989` is rejected by `reaching`;
- removing the arm split (`jne` at `0x5911937` → `nop`) is rejected by `guards`.

**Review correction (finding 1).** The first version of this packet proved the journal only on the
`!= 1` arm (call `0x59119d1`). Before this fix, the `0x5911a32` overlay and the `0x5911a33` clobber
both passed all 13 fact families (reproduced by running the families on each overlay). The new
facts and controls above close that gap. The earlier claims and controls are unchanged.

FDE body hashes are skipped for overlays. The reachability graph is built once from the
authenticated image.

Assumptions:

- Control enters each body only at its FDE start, and called routines return.
- SysV callee-saved registers are preserved.
- Writes through a pointer stay inside the object it addresses.
- Landing pads are entered at the post-prologue depth.

Unresolved:

- **Indirect dispatch.** 16 of the 630 ancestors are address-taken: `0x29781a0`, `0x2978c30`,
  `0x2979800`, `0x29799d0`, `0x2a109f0`, `0x2a12500`, `0x2a13770`, `0x2a92960`, `0x2b1df60`,
  `0x2cd8370`, `0x2cf0080`, `0x565dd80`, `0x56696e0`, `0x5a34440`, `0x5a6e1e0` and `0x5a82670`. An
  indirect call inside a region callee's transitive closure could enter one of them. That is not
  excluded here.
- **Completeness of the sinks.** Other writers of a slab's fields, for example a clear or a drop,
  are not enumerated.
- **Slab identity.** Whether the removal's book (from the perp fetch) and the shared insert's
  slab (R14) are the same object.
- **Unlink register provenance.** Where the unlink's R12 (`next`) and R14 (head) come from: the
  old head and the freed index are inferred, not derived.
- **The guarded counts.** What `[rsp+0x5e8]` (list A) and R15 (list B) count.
- **`[book+0x110]`.** Ring append loads `[rdi+0x110]` at `0x59118c5` and spills it to
  `[rsp+0x18]`. After `sub rsp, 8` it is passed as RDX to the shared insert (`0x59119bf`), which
  places its third argument at record `+0x28` (`[rsp+0x30]` → `[rsp+0x68]`, `0x58df37a`,
  `0x58df4ad`/`0x58df4b2`). The kind-3 record stores `[book+0x110]` at the same offset. Neither
  ring append's RDI as the book nor these moves are pinned facts yet.

No gate change is requested.

Next question: what writes `[book+0x110]`? Pin the ring-append and shared-insert moves into record
`+0x28`, then census the writers of book offset `+0x110`, before the crate's
`LevelDiffEvent::OrderRemoved` loses or replaces its `sz` field.
