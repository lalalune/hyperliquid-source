# RE-006: #115 modify re-placement: the book step's journal reaches the shared insert, which pushes its record before taking the slab free head

- Component ID: `orderbook` (issue #3915, RE-006 book transitions).
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: analysis base `524f4b8e6` (origin/main). No upstream source
  exists; independent static analysis only. Continues `RE-006-node115-modify-cancel-replace`, whose
  verifier this one adapts.
- Claim status: **observation** for decoded instructions, call edges, CFG walks, reaching
  definitions, RSP-depth censuses, dominators, CFG regions, the call-graph reachability scan and
  the indirect-transfer and materialization censuses of section (e).
  **Inference** for role names ("journal", "slab", "free head", "list A/B"), marked where used.
  Unresolved items are listed at the end.
- Scope included: arm X of the modify copy `0x555d440` from the removal's unlink (`0x58e3174`) to
  the shared insert's free-head load (`0x58df53b`): the journal hand-off through
  `0x559c760 → 0x58fc770 → 0x5901dd0 → 0x5911890 → 0x58df360`, the free-list push and pop, and every
  call site on the code between them. Section (c) adds record field `+0x28` in both records:
  the book pointer from the book step to ring append, the hand-off of `[book+0x110]` into the
  kind-2 (insert) and kind-3 (removal) records, and the name of that field from `Book`'s serde
  impls (`0x5913e10` serialize, `0x2fac6e0` sequence deserialize). It also adds a census of the
  insert record's stores, and the resulting `LevelDiffEvent` correction in `src/node115-orderbook`.
  Section (d) adds the size-modify record: the four record builders `0x5192060`, `0x25da3e0`,
  `0x5192240` and `0x25da200`, their direct callers, and the RSI source at the three calls in
  insert_order `0x5901dd0`. Section (e) classifies every indirect call and jump in the region
  callees' closure and finds every place the 16 address-taken ancestors' addresses are formed.
- Scope excluded: arm Y and the twin/CGU-A copies; callee internals other than those named; the
  meaning of the guarded counts; other writers of `Book.asset` (constructors, clones, map
  deserializers); the RSI sources of the `0x2c8` size-modify copies beyond their callers' loads;
  runtime behaviour. No progress gate changes.

## Reproduce

```sh
python3 research/work-items/RE-006-node115-modify-replace-slot-reuse/verify.py
(cd research/work-items/RE-006-node115-modify-replace-slot-reuse && sha256sum -c MANIFEST.sha256)
make verify
```

Python 3.12.3, Capstone 5.0.7 (required exactly) and NumPy 2.3.5 (required for the reachability
scan). A run takes about 10 minutes on a loaded 16-vCPU host. The section (e) census takes 2 to 3
minutes and runs three times: on the authenticated image and for each of its two controls.
`verify.py` authenticates the whole-file SHA-256, reads eh_frame through `tools/fde_extents.py`,
re-derives every record and requires `verification.json` to equal its summary byte for byte
(`--write` regenerates it). Nothing from the target is executed.

## Evidence

Coordinates are ELF virtual addresses. `records.json` holds 25 FDE identities, 32 direct calls,
249 instruction facts, 9 caller censuses, 11 walks, 119 reaching-definition rows, 2 scoped slot
rows, 2 import rows, 14 frame-slot censuses, 2 incoming-slot censuses, 3 dominator rows, 9 CFG
regions with a whole-`.text` reachability summary, 4 guards, 10 string literals, 1 reciprocal, 2
relocated `&str` slots, 21 unreachability rows, an indirect-dispatch census (section (e)) and 43
corruption controls.

Reaching definitions resolve switch tables (`lea base; movsxd [base+idx*4]; jmp reg`) the same way
the region and incoming-slot CFG does. insert_order needs this (table jump at `0x59025ae`); any
other indirect jump is still rejected.

Scoped slot rows (section (d)) are reaching rows for a slot whose whole-body census is too broad
to review: `[rsp+0x6f0]` in insert_order has 115 frame pointers below it. As in a slot reaching
row, the explicit stores that reach the use on every path must be exactly the listed definitions.
The pointer review is restricted to the instructions on some path from a definition to the use,
and the row records how many there are. Pointers taken elsewhere in the body are assumed not to
be written through by a callee in that region (see Assumptions).

Stack writes do not rely on Capstone's access flags alone. Capstone 5.0.7 marks the memory
destination of `movups` as read only, for example `movups xmmword ptr [rsp + 0x78], xmm0` at
`0x58df479`. The 16 bodies contain 178 such stores, and every other store form there (`mov`,
`movaps`, `movdqa`, `movdqu`, `movsd`, `dec`) is flagged correctly. Walks, slot reaching rows,
frame-slot censuses and the incoming census therefore also count a memory first operand of a
multi-operand instruction as written, unless the instruction is `cmp`, `test` or `bt`. None of
the 178 stores overlaps a slot that an earlier row relies on, so no earlier result changes. Before
this change, an SSE store over record `+0x28` (control below) passed every family.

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

### (c) Record `+0x28` is the book's `asset`

**Book pointer (observation).** Every row below is a reaching definition on all paths or a pinned
instruction.

- **Book step `0x559c760`:**
  - `a = [[rsi+0xa8]]` (`0x559c78d`, `0x559c799`; RSI from entry).
  - `dex = a / 10000`: `movabs rcx, 0x346dc5d63886594b`, `mul`, `shr rbp, 0xb` (`0x559c79c`..`0x559c7af`).
    A reciprocal row proves this is exact for every u64: m = ⌈2^75/10000⌉, and m·10000 − 2^75 = 432 ≤ 2^11.
  - `dex < [ctx+0x3ad0]` (`0x559c7b3`, `jae` at `0x559c7ba`).
  - `row = [ctx+0x3ac8] + dex·0x200` (`0x559c7c3`..`0x559c7ca`).
  - `i = a − dex·10000` (`0x559c7e2`, `0x559c7e9`), with `i < [row+0x10]` (`0x559c807`, `jae` at `0x559c80b`).
  - `book = [row+8] + i·0x120` (`0x559c811`..`0x559c819`); this is RSI at the prepare call `0x559c901`.
- **Prepare `0x58fc770`.** It saves RSI at `[rsp+0x70]` (`0x58fc78a`, the only writer in the body).
  It reloads it as RSI for insert_order (`0x58fcdc6` → call `0x58fcdce`).
- **insert_order `0x5901dd0`.** It saves RSI at `[rsp+8]` (`0x5901e33`, the only writer, no low
  pointers). It reloads that through R12 into RDI for ring append (`0x5903f9b`, `0x5903fa0` → call
  `0x5903fab`).
- **Ring append `0x5911890`.** RDI from entry gives:
  - `rbp = rdi` (`0x59118bd`);
  - `[rdi+0x110]` (`0x59118c5`);
  - the level map `rdi + 0xa8 + side·0x20` (`0x59118f1`, `0x59118f5`);
  - the slab `rbp+0x80` (`0x5911913`) and the accumulator `rbp+0x118` (`0x59119ae`, `0x5911a1c`).

  On both arms these reach the shared insert as RDI, RDX and R8.

**Hand-off into the insert record (observation).**

- **Ring append.** `mov rcx, [rdi+0x110]` / `mov [rsp+0x18], rcx` (`0x59118c5`, `0x59118cc`). The
  spill is the only definition of `[rsp+0x18]` reaching `sub rsp, 8` (`0x59119b5`) and the `== 1`
  reload `mov rdx, [rsp+0x18]` (`0x5911a29`). On the `!= 1` arm, a walk protects the slot (now
  `[rsp+0x20]`) across the `sub` and RDX from `mov rdx, [rsp+0x20]` (`0x59119bf`) to the call
  `0x59119d1`. Register rows give RDX = `0x59119bf` / `0x5911a29` at the two calls.
- **Shared insert.** `mov [rsp+0x30], rdx` (`0x58df37a`, RDX from entry, the only writer of the
  slot) reaches `mov rcx, [rsp+0x30]` (`0x58df4ad`). That feeds `mov [rsp+0x68], rcx` (`0x58df4b2`).
  This is the only definition of `[rsp+0x68]` reaching the record copy `0x58df4fb`, whose source
  is `lea rsi, [rsp+0x40]` (`0x58df4ea`) and size `0x2b8`. So record `+0x28` = `[book+0x110]`.
- **Low frame pointers.** The census lists six frame pointers below `0x70` in the shared insert.
  One is the copy's own source. Five unreachability rows show the record copy is not reachable from
  the other five: the append-path copy, the append-path pointer, two `slab.rs:78` panic-path
  pointers, and a landing pad that is also not reachable from the entry.
- **Record contents.** A census of the whole record frame `[rsp+0x40, rsp+0x2f8)` in the shared
  insert finds 12 writes and the same six low pointers. The ten writes before the copy are pinned:
  - tag `2` at `+0x0` (`0x58df4c3`);
  - the insert-before flag at `+0x8` and oid at `+0x10` (`0x58df499`, `0x58df49e`);
  - the size at `+0x18` (`0x58df4a3`);
  - px from element `+0xb0` at `+0x20` (`0x58df48d`, `0x58df4a8`);
  - `asset` at `+0x28` (`0x58df4b2`);
  - oid from element `+0xf0` at `+0x30` (`0x58df47e`, `0x58df4b7`);
  - the 20-byte user from element `+0xf8` at `+0x38` and `+0x48` (`0x58df471`/`0x58df479`,
    `0x58df463`/`0x58df46a`);
  - the side byte from element `+0xd2` at `+0x4c` (`0x58df485`, `0x58df4bc`).

  The other two writes (`0x58df6e5`, `0x58df6f1`) build the `slab.rs:78` panic message arguments.
  Two unreachability rows show the record copy is not reachable from them. The record therefore
  holds no other field, and no timestamp.

**Hand-off into the removal record (observation).**

- **Removal `0x58e2a80`.** It passes RCX = `[r14+0x110]`, RSI = `r14+0x80` and R9 = `r14+0x118`
  to the unlink (`0x58e314b`, `0x58e3165`, `0x58e3152` → call `0x58e3174`). All three use the same
  R14 definition (`0x58e2aa4`, `mov r14, rdi`).
- **Unlink `0x58dff20`.** It spills RCX (from entry) to `[rsp+0x38]` (`0x58dff90`). It reloads it
  (`0x58e0012`) and stores it to `[rsp+0x178]` (`0x58e0017`), which is record base `rsp+0x150`
  (tag 2 at `0x58e002e`, variant 3 at `0x58dfffb`) plus `0x28`. That store is the only definition
  reaching the `0x2b8` memcpy (`0x58e0064`, source `lea rsi, [rsp+0x150]` at `0x58e0057`). The
  census's other low pointers are either:
  - the 0x108-byte element copy into `[rsp+0x48, rsp+0x150)`, which ends below the slot; or
  - unreachability rows (after the copy, the panic path, landing pads).

**The field is `Book.asset` (observation for the serde code; binding inference below).**

- **Serialize `0x5913e10`** (RSI = self in R15, RDX = serializer in R14). It writes an 8-entry
  header (`mov edx, 8`, `0x5913e3a` → `0x57ce100`). Then it writes, in order, each field's key
  (when the struct-map flag `[r14+0xb]` is 1) and its value:
  - `halfs` (`SideMap`, `self+0xa8`);
  - `oid_to_key` (`self+0x0`);
  - `cloid_tracker` (`self+0x38`);
  - `bod` (`BookOrders`, `self+0x80`);
  - **`asset`**: key literal `0x937c66`, length 5 (`0x5913f9d`, `0x5913fa4` → `0x57cf860`), then
    **`mov rdx, [r15+0x110]`** (`0x5913fbb`) → `0x57d00b0`, the same callee that writes the u64
    values `last_trade_px` and `total_sz`;
  - then three out-of-line field writers: `user_states` (`self+0xe8`, `0x59d9190`),
    `last_trade_px` (u64 `self+0x108`, `0x59d8f50`) and `total_sz` (u64 `self+0x118`, `0x59d95c0`).

  All ten names and lengths are literal rows.
- **Sequence deserializer `0x2fac6e0` (writer of `+0x110`).** Its `invalid_length` calls pass the
  relocated `&str` slot `0x64642c0` = `"struct Book with 8 elements"` (`0x2facd40`, `0x2fad01a`).
  - Element 4 is guarded by `invalid_length(4)` (`mov esi, 4`, `0x2facd56`) and read by the call
    `0x2facc86` → `0x38d28a0` into `rsp+0x90`.
  - A walk keeps `[rsp+0x98]` unchanged from that call to `mov rcx, [rsp+0x98]` /
    `mov [rsp+8], rcx` (`0x2faccb1`, `0x2faccb9`).
  - That save is the only definition of `[rsp+8]` reaching `mov rax, [rsp+8]` (`0x2fad002`). The
    census's second writer, `0x2facdb1` (error-path cleanup), is not among the reaching
    definitions.
  - `mov [rbx+0x110], rax` (`0x2fad007`, RBX = RDI from entry) then stores element 4 into the
    output Book.

  Element 4 is the fifth field in declaration order, which the serializer names `asset`.
- **Binding (inference).** The serde impls and the book in sections (a) to (c) share the layout:
  - `bod: BookOrders` at `+0x80` is the slab that the shared insert indexes in `0x110`-byte entries;
  - `halfs: SideMap` at `+0xa8` is where ring append takes `book + 0xa8 + side·0x20`;
  - `total_sz` at `+0x118` is the accumulator that both records' callers pass as R8 or R9.

  The asset field is also how the book was found: `a / 10000` selects the perp dex and
  `a % 10000` the book. That `books[i].asset == a` holds is an invariant of book creation, not
  shown here.

**Result.** The `0x2b8` insert record (kind 2) and removal record (kind 3) both carry the book's
`asset` (u64) at `+0x28`. Neither record has a timestamp field, and the removal record has no size
field.

### (d) The size-modify record's `+0x28` is the book `asset`

**Four record builders (observation).** `0x5192060` and `0x25da3e0` push `0x2b8`-byte records,
and `0x5192240` and `0x25da200` push `0x2c8`-byte records (`imul rdi, rbp, size` and `mov edx, size`
for the copy from `lea rsi, [rsp+0x10]`). All four store `2` at record `+0x0` and `+0x8`, and RSI
at `+0x28` (`mov [rsp+0x38], rsi`: `0x51920dc`, `0x25da45c`, `0x51922bc`, `0x25da27c`). In
`0x5192060`, a census of the whole record frame `[rsp+0x10, rsp+0x2c8)` finds exactly ten writes:

- `2` at `+0x0` and `+0x8` (`0x51920ea`, `0x51920bf`);
- the old size `[rdi+0xe0]` at `+0x10` and the new size (RDX) at `+0x18` (`0x51920c8`, `0x51920cd`);
- px `[rdi+0xb0]` at `+0x20` (`0x51920d7`);
- **RSI at `+0x28`** (`0x51920dc`, RSI unchanged from entry);
- the oid `[rdi+0xf0]` at `+0x30` (`0x51920e1`);
- the user `[rdi+0xf8]` at `+0x38` and `+0x48` (`0x51920ac`, `0x51920a1`) and the side `[rdi+0xd2]`
  at `+0x4c` (`0x51920e6`).

The RSI store is the only definition of `+0x28` that reaches the record copy `0x519211d`. The
frame's three low pointers are the copy source, an unwrap panic after the copy and a landing pad;
two unreachability rows cover the last two.

**Direct callers (observation, whole-`.text` census).**

| Builder | Record | Callers |
| --- | --- | --- |
| `0x5192060` | `0x2b8` | insert_order `0x5901dd0` (`0x59031fd`, `0x5904d05`, `0x5905009`); `0x5909b30` (3) |
| `0x25da3e0` | `0x2b8` | `0x23ebea0` (3) |
| `0x5192240` | `0x2c8` | `0x5905cf0` (`0x59073fe`), `0x590da50` (`0x590f15e`) |
| `0x25da200` | `0x2c8` | `0x23f0a80` (`0x23f20f0`) |

**Journal.** In insert_order `0x5901dd0`, RCX at each of the three calls is a load of the
incoming journal slot `[rsp+0xed0]` (`0x59031e5`, `0x5904cf5`, `0x5904ff6`; register rows). That
is the slot that feeds ring append in section (a), so these records go to the journal that
receives the insert record.

**RSI at `0x5904d05` and `0x5905009` is `[book+0x110]` (observation).**

- `0x5904d05`: RSI = `[rsp+0x60]` (`0x5904ceb`). The only store reaching that load is
  `mov [rsp+0x60], rax` (`0x5904bcb`); the census's two low pointers are unwrap panics with
  unreachability rows. RAX there is `mov rax, [rsp+0x6f0]` (`0x5904bc3`).
- `0x5905009`: RSI = R14 (`0x5904ff0`), and R14 is `mov r14, [rsp+0x6f0]` (`0x5904fa8`).
- Two scoped slot rows show that `mov [rsp+0x6f0], rdx` (`0x5904867`) is the only store reaching
  either load. RDX is `mov rdx, [rbp+0x110]` (`0x5904860`). The five RBP definitions reaching it
  are all `mov rbp, [rsp+8]` (`0x5903b48`, `0x5904022`, `0x590431e`, `0x590461b`, `0x59046bb`),
  and each of those loads is reached only by `0x5901e33`, the book spill of section (c).
- Region pointers reviewed in the scoped rows (171 and 363 instructions): the closure state at
  `rsp+0x300` passed to `0x5b7f350`, the user copy at `rsp+0x670`, the Vec header at `rsp+0xc0`,
  and the slot itself. `0x59049a6` stores the slot's address at `[rsp+0x330]` in that closure
  state, and `0x5b7f350` is assumed only to read through it.

**RSI at `0x59031fd` is an asset id from the fill struct (observation, provenance partial).**

- RSI = `[rsp+0xe68]` (`0x59031d8`). The memcpy at `0x59031a8` copies `0x278` bytes from
  `rsp+0x300` (R12 = `0x590316a`) to `rsp+0xc20`, so the load reads field `+0x248` of that struct.
  A dominator row and two walks (both sides of the overflow branch `0x59031c5`) show that nothing
  stores to it between the copy and the load.
- The struct at `rsp+0x300` is itself a `0x278`-byte copy (`0x590311b`) of the struct at
  `rsp+0x7b0` (R12 = `0x5902f39`). A walk keeps its `+0x248` field (`[rsp+0x548]`) unchanged to
  `mul qword [rsp+0x548]` (`0x590312b`). With `movabs rax, 0x346dc5d63886594b` and `shr r13, 0xb`,
  this is the exact division by 10000 of section (c). The quotient is checked against
  `[ctx+0x7d0]` and scaled by `0x510` into `[ctx+0x7c8]`, with ctx = `[rsp+0x20]`, the entry R9
  (`0x5901e2e`, only writer).
- The book path does the same to `[book+0x110]` at `0x59048cd`..`0x59048fb`: same reciprocal,
  same ctx slot, same bound, stride and table. The field is used exactly as an asset id.
- Between the divide and the second copy, `0x5903192` passes the struct's address (RDX = R12) to
  the callee behind GOT slot `0x64e5ab0`. Whether the field still holds that value at `0x59031a8`
  is not shown.

**The `0x2c8` builders (observation, partial).** At `0x59073fe` and `0x590f15e`, RSI is
`[rsp+0x1468]` (`0x59073db`, `0x590f13b`). At `0x23f20f0` it is `[rsp+0x14c8]` (`0x23f20d0`).
Each is the only RSI definition reaching its call. Further back they are not traced.

**Result.** The size-modify record that insert_order `0x5901dd0` pushes into the book step's
journal is a `0x2b8`-byte record, the same size as the insert and removal records. Its `+0x28` is
the book `asset` at two of the three calls and an asset id from the fill struct at the third.
Apart from the new size (RDX) and RSI, every value in the record frame is a constant or comes from
the order element, so the record has no timestamp. The
`0x2c8` record of `0x25da200` has the same layout, with `+0x28` = RSI; its caller's source is not
resolved.

### (e) Indirect dispatch in the region callees' closure

**Question.** Section (b) follows direct and relocated-slot call edges only. Sixteen of the 630
ancestors are address-taken, so an indirect call or jump in the code that the regions run could
still enter one. This section classifies every indirect transfer in that code and finds every place
the sixteen addresses can come from.

**Closure (observation).** The walk starts at the 64 region callees. It follows the reachability
edges of section (b) and every static target of an indirect transfer, found by the value terms
below. Static register and memory transfers name ten callees that the calling FDE's direct
edges lack, for example `0x6355830` (through `mov reg, [rip+0x64df480]`) and `0x63be5c0`. The
closure grows from the direct walk's 1,573 FDEs to 1,578. It holds four ancestors: the targets of
the guarded post-match calls of section (b) (`0x58e2a80`, `0x58f6080`, `0x58e0280`) and the unlink
`0x58dff20`. None of the sixteen address-taken ancestors is in the closure.

**Value terms (method).** For each register or memory transfer, an all-path backward search finds
where the target comes from. Each source is an incoming argument, a callee's return, a RIP-relative
load or address, a load through another term, a stack store (also through `movups`), or an opaque
instruction. Calls define the caller-saved registers. A definition met again on the same search path
adds nothing. A jump through a register that is not a switch table ends a path. A target is static
when every source is a RIP address, a load from a RIP slot, or a load at a fixed offset from a RIP
address or from a relocated slot's value. Relocated slots resolve through `.rela.dyn` and
`.rela.plt`.

**Census (observation).** The closure holds 6,318 indirect transfers:

- 5,067 go through a RIP-relative slot (`call/jmp [rip+slot]`);
- 84 are switch-table jumps: 77 through `lea; movsxd; jmp` tables as in section (b), and 7 through
  five relative `.rodata` tables (`add(movsxd [T+i*4], T)`, T a RIP address on every path). A
  relative table is read up to the first entry that does not land on an instruction of its FDE;
  each of the five has four. Two of the seven jumps bound the index to four (`cmp r14, 3; ja`
  before `0x51d47de`, `and edx, 3` before `0x5c87ea4`). For the other five
  (`0x35c17b5`, `0x35c1a33`, `0x4d3a81b`, `0x4d3ab1e`, `0x54924da`) the bound is not read (see
  Assumptions);
- 1,167 go through a register or memory operand: 1,025 `call reg`, 91 `call [mem]`, 44 `jmp reg`
  and 7 `jmp [mem]`. 979 of them are static on every path.

`sites_sha256` pins the classification of all 6,318.

**No static target is a target (observation).** No slot transfer, switch table or static register
or memory transfer names one of the ten slots below, a row of their tables, or one of the sixteen
functions.

**Where the sixteen addresses come from (observation).** The target is position-independent
(`ET_DYN`, `FLAGS_1` `PIE`, no `TEXTREL`), so code obtains an address only from a RIP-relative
operand or from relocated data. A whole-`.text` scan finds every decoded
instruction whose RIP-relative operand addresses one of the sixteen functions or a table row from
the first row to the slot. It allows an immediate of 0, 1, 2 or 4 bytes after the displacement. All
relocations (`.rela.dyn` and `.rela.plt`) are also scanned. The result is 17 instructions and 10
relocation slots, and none of the 17 is in the closure:

| Ancestor | Held by | Formed at (FDE) |
|---|---|---|
| `0x29781a0` | slot `0x64429f8`, table from `0x64429e0` | `lea` `0x2982d67` (`0x2982cc0`) |
| `0x2978c30` | slot `0x6442cd8`, table from `0x6442cc0` | `lea` `0x297db43` (`0x297dac0`) |
| `0x2979800` | slot `0x64428f8`, table from `0x64428e0` | `lea` `0x297f967` (`0x297f8c0`) |
| `0x29799d0` | slot `0x6442718`, table from `0x6442700` | `lea` `0x297e092` (`0x297dfe0`) |
| `0x2a92960` | slot `0x64471b8`, table from `0x64471a0` | `lea` `0x2aee351` (`0x2aeaef0`), `lea` `0x2cb9881` (`0x2cb6500`) |
| `0x2b1df60` | slot `0x6449fb0`, the table's first row | `lea` `0x2b3ac57` (`0x2b3aba0`) |
| `0x2cf0080` | slot `0x644f6d8`, table from `0x644f6c0` | `lea` `0x2962510` (`0x29624c0`) |
| `0x5a34440` | slot `0x64b8a18`, table from `0x64b8a00` | `lea` `0x5a6ce58` (`0x5a6cbc0`) |
| `0x5a82670` | slot `0x64b91c0`, table from `0x64b91a8` | `lea` `0x5a82015` (`0x5a81ed0`) |
| `0x5a6e1e0` | `.got` `0x64e71d0` | only `call [rip]` `0x2a929ba` (`0x2a92960`) |
| `0x2a12500` | — | `lea` `0x29588bf` (`0x29587b0`) |
| `0x2a109f0` | — | `lea` `0x295a2ef` (`0x295a260`) |
| `0x2a13770` | — | `lea` `0x295f18c` (`0x295f0f0`) |
| `0x2cd8370` | — | `lea` `0x2cef8f7` (`0x2cef8f0`) |
| `0x565dd80` | — | `lea` `0x4f0d735` (`0x4f0d6b0`) |
| `0x56696e0` | — | `lea` `0x59eae99` (`0x59eae00`) |

Eight tables have four rows: a relocated drop routine, a size, an alignment of 8, and the
ancestor. The sizes are `0x50`, `0x30`, `0x50`, `0x60`, `0x718`, `0x10`, `0xb8` and `0x2d80`.
`records.json` pins each header. The `0x6449fb0` table starts at the slot. Its rows are not pinned;
read once, they are seven relocated code pointers, then `0x390`, `0x20` and `0x30`. No relocation
addend and no RIP-relative `lea` target is a later row of a four-row table, or lies in `.got`. The
sixteen are exactly the ancestors whose address is a `lea` target or a relocation addend.

How the forming code uses them (observation from the listed sites; roles are inference):

- `0x2982cc0`, `0x297f8c0`, `0x297dac0`, `0x297dfe0` and `0x29624c0` store a fresh box and the table
  into two adjacent fields of the object in RBX, or reload that pair on another path. Both paths
  then call `[table+0x18]` (`0x2982d87`, `0x297f987`, `0x297db5a`, `0x297e0aa`, `0x296252d`). A
  boxed one-method trait object.
- `0x2aeaef0`, `0x2cb6500` and `0x5a6cbc0` copy a state into a new box (`0x718`, `0x718` and
  `0xb8` bytes). They pass a `.rodata` address, a length (`0x19`, `0x19`, `0x1b`), the box and the
  table to `0x15d63c0`. `0x5a81ed0` tail-jumps to `0x15d6ef0` with a `.rodata` address or zero
  (`cmovne`), length `0x1f`, a `0x2d80`-byte box and the table. Likely a named thread or task
  spawn.
- `0x2b3aba0` writes `0xcc`, `0`, the table and `0` to `[rsp+0x80..0xa0)`, the start of a record
  that it fills further. That matches a tokio raw-task header: initial state `0xcc`, then the
  vtable.
- `0x29587b0` stores the pair (`0x2a12500`, `rsp+0xc8`) into a 16-byte ring slot. `0x295a260`,
  `0x295f0f0`, `0x4f0d6b0` and `0x59eae00` pass (object, code, stack data) to `0x5bbfe20`. Likely
  job queues.
- `0x2cef8f0` (39 B) stores `0x2cd8370` at `[rsp]` and passes `rsp` and table `0x6440b48` to
  `0x5c99970`. That callee imports `sigaction`, `signal` and `pthread_getattr_np`: the C `main`
  entering the Rust runtime, with `0x2cd8370` as the program's main.

**Residual (observation).** 188 transfers in 74 FDEs keep at least one source outside the static
view: an argument, a return, the frame, or an object reached through one. A slot-held ancestor can
be loaded as `[P+d]` only if `P = slot - d`. Under the model in Assumptions, P is a materialized
address: a RIP-relative `lea` target or a relocation addend. The scan takes any REX prefix and
undecoded bytes too, so the set over-approximates.

- **71 are excluded.** Every dynamic source is a load at a displacement (`0x8`, `0x10`, `0x20`,
  `0x28` or `0x40`) where no target slot minus that displacement is a materialized address.
- **117 in 59 FDEs stay open.** 44 use a plain function pointer: from an argument, a return,
  the frame, an opaque instruction, an indexed load, or an `add` whose base is not a RIP address on
  every path. 73 load at a compatible displacement:
  - 46 at `+0`, compatible only with the `0x6449fb0` table;
  - 10 at `+0x18`, compatible with the eight four-row tables;
  - 17 at `+0x30`, `+0x38`, `+0x48`, `+0xf0` or `+0xf338`, where some materialized address lies
    at that distance before a slot.

**Answer.** Every static indirect transfer is excluded. None of the closure's code forms one of the
sixteen addresses, a table row address or a `.got` address. `0x5a6e1e0` is only called through its
`.got` entry, at `0x2a929ba` outside the closure; no instruction loads that entry and no relocation
points at it, so under the model it cannot reach the closure. The other fifteen could be entered
only through the 117 open transfers, and only if a caller or a heap object handed the closure one
of the nine tables or one of the fifteen addresses. Showing that no such value reaches them needs
the static types of those pointers. That is not done here.

## Implementation and comparison

`src/node115-orderbook` models modify as cancel then insert and does not track slab indices, so
slot reuse is not yet comparable.

Section (c) corrects the crate's `LevelDiffEvent` (`src/priority_level.rs`):

- `OrderRemoved` carried `sz`. The kind-3 record has no size field
  (`RE-006-node115-book-order-unlink`), and its `+0x28` is the book `asset`. `sz` is replaced by
  `asset: u64`.
- `OrderInserted` carried `timestamp`. The record census above finds no timestamp, and its `+0x28`
  is the book `asset`. `timestamp` is replaced by `asset: u64`.
- `PriorityLevelQueue::insert_resting` and `remove_order` take the book `asset`. `timestamp` still
  feeds the priority ring entry.
- `OrderSizeModified` carried `timestamp`. Section (d) shows that the size-modify record holds no
  timestamp. Besides constants, the new size (RDX) and fields of the order element, it stores only
  RSI, at `+0x28`, which is the book `asset`. The field is replaced by `asset: u64`, and
  `PriorityLevelQueue::modify_order_sz` and `OrderRecord::modify_sz` take the asset instead of a
  timestamp. The doc comments now cite `0x5192060`, the `0x2b8`
  builder that insert_order calls. `LEVEL_MODIFY_DIFF_BYTES` (712) keeps its value and is
  documented as the record size of the `0x2c8` builders.

The only users are the crate's own tests (`rg` over every Rust file).
`tests/integration.rs`, `tests/priority_expiry.rs` and `tests/modify_price_guard.rs` pass the asset.
`priority_level_queue_splicing_modify_sz_diff_and_layout_match_node115` in `tests/integration.rs`
asserts the full event at each of the three emission sites:

- the `OrderInserted` of the `!= 1` arm (`None`, call `0x59119d1`), steps 1 and 2;
- the `OrderInserted` of the `== 1` arm (`Some(priority)`, call `0x5911a3f`), steps 3 to 5. Their
  `insert_before_oid` values are `Some(100)`, `Some(102)` and `Some(102)`: the oid of the range hit
  or of `level.cursor` (`0x591197d..0x5911a03`), which the shared insert loads from the slot
  (`0x58df400`) and stores at record `+0x10` (`0x58df49e`);
- the `OrderRemoved` of step 7.

**Review correction (round 3).** The previous version of this paragraph said that mutating either
emitted `asset` fails the integration test. Only the `!= 1` arm insert and the removal were
asserted, so the `== 1` arm insert, which models the arm of review finding 1, was unguarded.
Single-line mutants of `src/priority_level.rs` (SHA-256 `5e9e995d…221a`), each run with
`cargo +1.95.0 test --offline` (36 tests) and then restored:

| Mutant | Line | Before the fix | After the fix |
| --- | --- | --- | --- |
| `!= 1` arm insert `asset: asset ^ 1` | 236 | fails `integration.rs:528` | fails `integration.rs:528` |
| `== 1` arm insert `asset: asset ^ 1` | 274 | all 36 pass | fails `integration.rs:585` |
| `== 1` arm insert `asset: 0` | 274 | all 36 pass | fails `integration.rs:585` |
| `== 1` arm insert `asset: timestamp` | 274 | all 36 pass | fails `integration.rs:585` |
| `== 1` arm `insert_before_oid: None` | 273 | all 36 pass | fails `integration.rs:585` |
| removal `asset: asset ^ 1` | 341 | fails `integration.rs:601` | fails `integration.rs:626` |

The fix adds one assertion of all five `OrderInserted` events after step 5; no model code changes.

After the section (d) change, the same harness on the new `src/priority_level.rs` (SHA-256
`d0a0488d…e7c5`, 38 tests) kills all nine mutants. The six above fail at the same
`integration.rs` lines. The three new ones all fail `integration.rs:605`, the size-modify
assertion with `asset` = 10005: the `OrderSizeModified` push with `asset: asset ^ 1` or
`asset: 0`, and `modify_order_sz` forwarding `asset ^ 1` to `modify_sz`.

Merge #11149 (`ec8efcfac9`, landed while this was rebased) moved the `OrderInserted` push after a
shared `link_resting`, so the current file (SHA-256 `c0a97be0…1c19`, 38 tests) has one insert
push for both arms. On it the same harness kills all seven applicable mutants: the insert's
`asset ^ 1` and `asset: 0` (`integration.rs:528`), its `insert_before_oid: None` and
`link_resting` returning `None` for the priority arm (`:585`), the removal's `asset ^ 1` (`:626`),
and the size-modify `asset ^ 1` and the forwarded `asset ^ 1` (`:605`).

## Results and limitations

`verification.json` records the result. All facts pass, and each of the 43 corruption controls is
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
- removing the arm split (`jne` at `0x5911937` → `nop`) is rejected by `guards`;
- section (c) controls:
  - ring append loading `[rdi+0x118]` is rejected by `insns`, and so are a book-step stride of
    `0x90`, a removal passing `[book+0x108]`, the serializer reading `self+0x118` for `asset`, and
    the sequence deserializer storing element 4 at `+0x108`;
  - a shared-insert spill to `[rsp+0x38]`, a record store to `+0x20`, a second `[rsp+8]` write
    in insert_order and a second unlink spill write are rejected by `reaching`;
  - a write to `[rsp+0x20]` after the `sub` and an overwrite of the element-4 result word are
    rejected by `paths`;
  - the reciprocal constant + 1 is rejected by `reciprocals`;
  - the `asset` key lea moved by one byte is rejected by `literals`;
  - the `Expected` lea moved to the length word is rejected by `str_slots`;
  - a reuse-path `jmp` looping back before the record copy is rejected by `unreachable`;
- SSE-store controls:
  - `movups [rsp+0x20], xmm0` after ring append's `sub` (`0x59119b9`) is rejected by `paths`.
    Before the change, `paths` missed it, and only the clobbered `mov rdi, r13` was caught;
  - `movups [rsp+0x60], xmm0` over record `+0x20..+0x30` (`0x58df4b7`) is rejected by `reaching`.
    Before the change, it passed every family;
  - an extra record store `mov [rsp+0x50], rax` (`0x58df45e`) is rejected by `frame_slots`.
    Before the census, it passed every family.

- section (d) controls:
  - an SSE store `movups [rsp+0x6f0], xmm0` at `0x59049a6`, inside the asset spill's region, is
    rejected by `scoped_slots`, and so is an extra frame pointer `lea rax, [rsp+0x6e8]` at
    `0x59049c3`;
  - RSI clobbered before the call `0x5904d05` (`0x5904cf0`) and a second record `+0x28` store in
    `0x5192060` (`0x51920e1`) are rejected by `reaching`;
  - a store to the second fill copy's field before the RSI load (`0x59031ba`) is rejected by
    `paths`;
  - `0x25da200` storing RDX at record `+0x28` is rejected by `insns`.

- section (e) controls:
  - a `lea` in the closure function `0x5911dd0` (`0x59124be`) retargeted to the table `0x64429e0`
    is rejected by `indirect`: the materialization census gains a row;
  - the `memcpy` slot load feeding `call r15` at `0x5912459` replaced by `mov r15, [rdi+0x18]`
    (`0x591244a`) is rejected by `indirect`: the site classification changes.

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
- In a scoped slot row, no callee in the definition-use region writes the slot through a frame
  pointer taken outside that region.
- The closure run by `0x5b7f350` only reads the asset through the slot address captured at
  `0x59049a6`.
- Section (e): every code or table pointer that an indirect transfer uses is a materialized address
  (a RIP-relative `lea` target or a relocation addend), copied unchanged through registers or
  memory. Code does not compute one by arithmetic or offset it before the transfer. A relative
  switch index selects only the four entries read for its table.

Unresolved:

- **Indirect dispatch (narrowed in section (e)).** The 117 open transfers in 59 FDEs take their
  target from arguments, returns, the frame or heap objects. Excluding them needs the types of
  those pointers. `indirect.residual` in `records.json` lists all 188 dynamic transfers with the
  slots each is compatible with; the 117 are those with a non-empty list.
- **Completeness of the sinks.** Other writers of a slab's fields, for example a clear or a drop,
  are not enumerated.
- **Slab identity.** Whether the removal's book (from the perp fetch) and the shared insert's
  slab (R14) are the same object.
- **Unlink register provenance.** Where the unlink's R12 (`next`) and R14 (head) come from: the
  old head and the freed index are inferred, not derived.
- **The guarded counts.** What `[rsp+0x5e8]` (list A) and R15 (list B) count.
- **Other writers of `Book.asset`.** Only the sequence deserializer `0x2fac6e0` is read. Its
  same-size twin `0x2fad290` stores `[rbx+0x110]` at `0x2fadbb7`. Book construction for a new
  asset, clones, and the map deserializers that use the same `Expected` slots are not read. The
  invariant `books[a % 10000].asset == a` is therefore inferred, not shown.
- **Fill-struct provenance.** RSI at `0x59031fd` is field `+0x248` of a struct built by the calls
  at `0x5903041` (`0x5588d90`), `0x590306b` (`0x5911dd0`) and `0x5903073` (`0x5948250`). It is
  divided like an asset id, but that it equals `[book+0x110]` is not shown, and `0x64e5ab0`
  receives the struct's address before the second copy.
- **`0x2c8` builders.** Their callers' RSI sources (`[rsp+0x1468]`, `[rsp+0x14c8]`) and the book
  type that uses the `0x2c8` journals are not traced. The `0x5909b30` and `0x23ebea0` calls of the
  `0x2b8` builders are only censused.
- **Element-4 decoder.** `0x38d28a0` is not read; that it decodes a u64 follows only from the
  serializer side.

No gate change is requested.

Next question: for the 117 open transfers of section (e), which callers supply the pointer?
Start with the 46 `+0` loads, which could only reach the `0x6449fb0` table. Also: trace field
`+0x248` of the fill struct at `rsp+0x7b0` in insert_order back through `0x5588d90` and
`0x64e5ab0` to the book or order asset.
