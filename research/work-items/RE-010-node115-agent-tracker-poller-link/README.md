# RE-010 #3914: on the loader's "fresh" arm, the locally restored layout-A box becomes the selector's `rdi`, so `0x548ce30` receives a clone of its AgentTracker

- Component ID: `l1-shared` (issue #3914). This answers the question that
  `RE-010-node115-agent-tracker-restore-link` and `RE-010-node115-agent-tracker-selector-clone` left open:
  is the selector box the locally restored layout-A box? It traces the box from the local-state materializer
  call `0x2cc19ea` to the selector call `0x2cb7a0f`.
- Target release and full SHA-256: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: base `9ec5f3d02e` (first version `b209c5f583`). No reference source is used.
- Claim status: static observations of the target bytes.
  - Paths are decoded by the shared `tools/x86_115.py` and walked with the restore-link engine. The engine is
    imported from `../RE-010-node115-agent-tracker-restore-link/verify.py` and pinned by SHA-256 `99663a9d…`.
    It is extended locally for indexed memory operands and for register snapshots.
  - The census and reaching definitions use capstone CFGs with jump tables resolved: 15 tables in the loader
    and 6 in the parent.
  - "Loader", "parent", "poller", "self", "fresh arm" and "child drop" are inferred labels. The variant names
    are the strings the loader logs. The node is not executed.
- Scope included:
  - the loader `0x2cc1120` from `0x2cc19d4` to its Ready epilogue store `0x2cc9332`, with its enum dispatch,
    the tag/payload join `0x2cc1295`, and the writers and readers listed below;
  - the Ready path of the parent `0x2cbbbe0` (`0x2cbc4a2` to its epilogue store `0x2cbdb10`), its
    output-pointer census, and the child-future drop `0x2ca5a00` it calls;
  - the poller `0x2cb6500` from `0x2cb775a` to the selector call `0x2cb7a0f`;
  - the reaching definitions of the selector `rdi` and the parent-call `rdi` in both pollers;
  - sixteen exact FDE extents and four slots;
  - the drops `0x2c826a0` and `0x2ca66b0` on the walked states, and the box drop `0x2ca6e30`'s exit;
  - the loader's enum drop `0x2cc28c3..0x2cc2915`, executed on the walk's tag (Evidence 1);
  - one-level scans of the five functions that can reach a tracked value by reference (Evidence 7);
  - the other side of the 24 stated branches whose outcome is not derived (Evidence 8): 21 explored path by
    path; the other 3 (`0x2cc1d19`, `0x2cc29d1`, `0x2cc2be3`) lead into the other arms, which free the box at
    `0x2cc39a1` and reach the join. Every path through that call is followed to the dispatch, under a stated
    assumption on a vector length.
- Scope excluded:
  - the other enum arms, "network upgrade" (0), "stale" (2) and "missing" (3), apart from their definitions at
    the join and the paths through the box drop call `0x2cc39a1` in their region;
  - the `[rsp+0x760]` source of the result (`0x2cc6f86`);
  - the twin chain `0x2aeaef0` → `0x2af0660` beyond its first hop;
  - whether the stated branch outcomes outside the enum dispatch and the enum drop are feasible together;
  - execution of the node. The packet executes only decoded instruction fragments on chosen inputs.

## Question

Is the box that a poller passes to the selector `0x5a6bfb0` (and so, cloned, to `0x548ce30`) the layout-A box
restored from the local state file?

## Reproduce

```sh
python3 research/work-items/RE-010-node115-agent-tracker-poller-link/verify.py
```

`verify.py` first checks the digest, the FDE extents, the slots and the engine digest. It then:
- walks three paths with 30 stated branch outcomes. Where a branch tests bytes or registers the walk knows
  concretely, it derives the outcome and requires it to equal the stated one (3 branches, Evidence 6);
- walks the three drops that receive a pointer into their caller's state from their entry to their `ret`, with
  the caller's argument and the bytes the caller's walk knows at the call (6 branches, all derived);
- executes the decoded enum dispatch, its logged copy and the name-table reads on concrete inputs (the
  stored tag among them), with every immediate, displacement, scale and table base taken from the bytes;
- executes the decoded enum drop `0x2cc28c3..0x2cc2915` the same way, from the walk's `r15`, `[rsp]`, tag and
  payload at `0x2cc28c3`, so the guard `0x2cc28d8` of the box drop call `0x2cc28f7` is derived, not stated;
- checks which calls reach a tracked value by reference, and scans the five callees that do (Evidence 7);
- explores the other side of the 24 stated branches whose outcome is not derived, from a copy of the walk's
  state at each branch (Evidence 8);
- follows every path through the other arms' box drop call `0x2cc39a1` to the join and executes the decoded
  compare and dispatch on the tag those paths deliver (Evidence 8, "arm drop");
- builds the CFGs for the census;
- compares everything with its claims and with `facts.json`;
- reruns the analysis under fifty-six patches, fifty-two of one byte and four of a run of two to four
  bytes. Twenty-three of them must break a named check: the two receive checks, the three escape checks
  ("escape writes", "escape stores", "escape uses"), the enum drop, the off-walk audit and the arm drop;
- repeats the by-reference check with a 0x1000-byte window and four hops (`wide_window`).

It takes under a minute (20 s on the 16-vCPU build box).

## Evidence

All addresses are VAs. The box is the value that the materializer slot `0x64e73a0` (RELATIVE to `0x3c13610`)
returns at `0x2cc19ea`, called with `rdi = r15`, `rsi = rsp+0x140` and `rdx = rsp+0x1440`. Earlier packets
cover the box's inputs:
- `RE-017-node115-local-hardfork-materialization` and `RE-017-node115-local-json-hardfork-materialize` trace the
  local reader's allocation through `0x26a3610` (called at `0x2cc1249`) to that `r15`.
- `RE-010-node115-agent-tracker-restore-link` traces the JSON tracker into the box at `+0x3af0`.

A call "receives" an object below when one of its argument registers points into it. A symbolic value counts
as a pointer to offset 0 of itself. It receives a tracked pointer "by reference" when an argument register
points at a word the walk has stored that holds the pointer, or at most 0x400 bytes below it, also through up
to three stored pointers. The by-reference rows are the same with a 0x100-byte window.

1. Loader `0x2cc1120`. "Self" is its `rsi`, saved at `[rsp]` by `0x2cc1171`. Its result pointer is `rdi`,
   saved at `[rsp+0x98]` by `0x2cc1157`.

   The walk runs from `0x2cc19d4` to `0x2cc9336` with 23 stated branches. It has three indexed operands: two
   loads from the variant-name tables (`0x2cc136a` and `0x2cc1375`, bases `0x4588a0` and `0x60fa04`) and a
   byte compare (`0x2cc25c1`). It has no indexed store. Along the walk:
   - `0x2cc19f4`: `self+0xe0 = box`.
   - `0x2cc2bbd..0x2cc2bdc`: `rbx = self+0xe0` and `rbp = 0x8000000000000001`, then a jump to the join
     `0x2cc1295`.
   - `0x2cc129c`/`0x2cc12a0`: `self+0x18 = 0x8000000000000001` (the tag) and `self+0x20 = box` (the payload).
   - `0x2cc1349..0x2cc135f` computes the logged index from `self+0x18` with `rbx = 2^63` (snapshot at
     `0x2cc1354`), the same decoding as the dispatch.
   - The dispatch `0x2cc1457..0x2cc151d` takes `jae 0x2cc151a` and then `jne 0x2cc1649`.
   - `0x2cc1651`: `r15 = self+0x20`. `0x2cc16ae`: `[rsp+0x20] = r15`.
   - `0x2cc28c3..0x2cc2915` drops the enum at `self+0x18`/`+0x20` (`r15` is self here). It can call the box drop
     `0x2ca6e30` on the payload:

     ```
     0x2cc28c3 mov rsi, [r15+0x18]        ; tag
     0x2cc28c7 movabs rcx, 2^63
     0x2cc28d1 lea rax, [rcx+2]
     0x2cc28d5 cmp rsi, rax
     0x2cc28d8 jl 0x2cc2915               ; 7c 3b
     0x2cc28da mov rdi, [r15+0x20]        ; payload
     0x2cc28de..0x2cc28ed                 ; index, decoded as in the dispatch; cmp rax, 2
     0x2cc28f1 jae 0x2cc28fe
     0x2cc28f3 mov r15, [rsp]
     0x2cc28f7 call 0x2ca6e30             ; the box drop, rdi = payload
     0x2cc28fc jmp 0x2cc2915
     0x2cc28fe mov r15, [rsp]
     0x2cc2902 jne 0x2cc2915              ; flags of cmp rax, 2
     0x2cc2904 test rsi, rsi
     0x2cc2907 je 0x2cc2915
     0x2cc2909 shl rsi, 2                 ; then deallocator slot 0x64df4a0 at 0x2cc290f
     ```

     `verify.py` executes these decoded instructions with the walk's `r15` and `[rsp]` (both self), its payload
     (the box) and each tag below, until `0x2cc2915`, `0x2cc28f7` or `0x2cc2909`:

     | tag | branches met | reaches |
     | --- | --- | --- |
     | `2^63` (index 0) | `0x2cc28d8` taken | `0x2cc2915` |
     | `2^63+1` (stored by the walk, index 1) | `0x2cc28d8` taken | `0x2cc2915` |
     | `2^63+2` (index 2), `0x10`, `2^63-1` | fall, `0x2cc28f1` taken, `0x2cc2902` fall, `0x2cc2907` fall | `0x2cc2909` |
     | `2^63+3` (index 3), `2^64-1` | fall, `0x2cc28f1` taken, `0x2cc2902` taken | `0x2cc2915` |
     | `0` | fall, `0x2cc28f1` taken, `0x2cc2902` fall, `0x2cc2907` taken | `0x2cc2915` |

     The signed compare sends both tags whose index is below 2 to `0x2cc2915`, so no tag above reaches the box
     drop call. For the stored tag (signed `-2^63+1` against `-2^63+2`) the derived outcome of `0x2cc28d8` is
     the stated one, and the box is not freed here. Index 2 passes the payload and `tag << 2` bytes to the
     deallocator slot (inferred: a vector of 4-byte elements whose capacity is the tag word).
   - `0x2cc292f..0x2cc294e`: memcpy(result, `rsp+0x1e60`, 0x308), then `result+0x380 = [rsp+0x20]`, which is
     the box. The walk then stores `+0x388..+0x3b0`, sets `al = 1` (`0x2cc2988`) and jumps to `0x2cc9332`.
     There it stores `al` to `self+0x4e` (`r15` is self at that point), and the epilogue returns.

   At the end of the walk, `result+0x380` is still the box.

   The walk starts with `r12 = self+0x50`. The census shows that the only reaching definitions of `r12` at
   `0x2cc19d4` are `lea r12, [r15+0x50]` (`0x2cc11c1`, `0x2cc11db`), and that `r15` there is only
   `mov r15, rsi` (`0x2cc1154`) of the entry `rsi`. The walk does not redefine `r12`, so right after the join
   `0x2cc12a8`/`0x2cc12ab` call `0x2c826a0(self+0x50)`, the drop of the sub-future at `self+0x50`. It is the
   only call on the walk whose argument registers point into self, the result, `rsp+0x20` or the box. Three
   calls on the walk receive the box or `self+0x50` by reference: this drop, `0x2cbfd10` and the log call
   (Evidence 7).
   - In state 3 (`cmp byte [rdi+0xf8a], 3` at `0x2c826a4`, that is `self+0xfda`), the drop frees the u32 vector
     at `self+0xe8`/`+0xf0` and calls `0x2ca6e30` on `[rdi+0x90]` = `self+0xe0`, the box (`0x2c826ed`,
     `0x2c826f4`). `0x2ca6e30` has no `ret`: its normal exit is `mov esi, 0x42c8` (`0x2ca7760`) and
     `jmp [0x64df4a0]` (`0x2ca7778`, RELATIVE to the deallocator `0x635de30`).
   - The fresh arm sets `self+0xfda` to 1 first: `0x2cc2bd2` stores the word `0x0100` at `self+0xfd9`. The
     walk tracks that byte. The drop walk reads 1 at `0x2c826a4`, derives `jne 0x2c82700` taken and returns
     with no call and no store, so the box is not freed.
2. Enum dispatch. The decoded sequence is:

   ```
   mov rdx, [rsp]
   mov rax, [rdx+0x18]
   mov rcx, rax
   movabs rsi, 2^63
   xor rcx, rsi
   test rax, rax
   mov eax, 2
   cmovs rax, rcx
   lea rcx, [rax-2]
   cmp rcx, 2
   jae 0x2cc151a          ; at 0x2cc151a:
   test rax, rax
   jne 0x2cc1649
   ```

   - `verify.py` executes these decoded instructions (operands, immediates, condition codes and branch
     targets all from the bytes) with `[rsp]` = self and `self+0x18` = the tag, until one of `0x2cc1489`,
     `0x2cc1523` or `0x2cc1649`. The result is the index `tag ^ 2^63` when the tag's sign bit is set, and 2
     otherwise:

     | tag | index | `0x2cc1483` | `0x2cc151d` | reaches |
     | --- | --- | --- | --- | --- |
     | `2^63` | 0 | taken | fall | `0x2cc1523` |
     | `2^63+1` (stored by the walk) | 1 | taken | taken | `0x2cc1649` |
     | `2^63+2` | 2 | fall | | `0x2cc1489` |
     | `2^63+3` | 3 | fall | | `0x2cc1489` |
     | `0x10` | 2 | fall | | `0x2cc1489` |

   - The stored tag is the walk's `self+0x18`, and its outcomes equal the stated ones.
   - Index 1 goes to `0x2cc1649` (clears `self+0x4a`) and falls into `0x2cc1651`. Index 0 goes to `0x2cc1523`
     (clears `self+0x49`) and jumps to the same `r15 = self+0x20` read. Indices 2 and 3 go to `0x2cc1489`.
   - The logged copy `0x2cc1349..0x2cc1363`, executed with the walk's `rbx = 2^63`, gives the same index for
     every tag above.
   - Executing `0x2cc1363..0x2cc137c` for indices 0..3 reads the length table at `0x4588a0` (scale 8) and the
     rel32 table at `0x60fa04` (scale 4) and yields the names 0 `network upgrade`, 1 `fresh`, 2 `stale` and
     3 `missing`.
3. Loader census, from the CFG of the whole FDE:
   - Explicit writers through a self-derived register:
     - `self+0x20`: only `0x2cc12a0`.
     - `self+0x18`: only `0x2cc129c`.
     - `self+0xe0`: `0x2cc19f4` (the box) and `0x2cc20c7` (`rcx`). `0x2cc20c7` reaches
       neither `self+0xe0` read that feeds the join (`0x2cc2bbd`, `0x2cc35d6`).
   - The only addresses taken below `self+0x28` are `self+0x10` (`0x2cc7e57`) and `self+0x8` (`0x2cc7e77`).
     Neither reaches the dispatch.
   - Every path from the entry to the dispatch passes the join.
   - At the join (predecessors `0x2cc128b`, `0x2cc2bdc` and `0x2cc39f8`), the tag `rbp` has five definitions:
     - `0x2cc1283`: `2^63+3`;
     - `0x2cc2bce`: `2^63+1`;
     - `0x2cc376f`: `2^63`;
     - `0x2cc3958`: a loaded word;
     - `0x2cc3beb`: `2^63+1`.
   - The payload `rbx` has five definitions:
     - `0x2cc121c`: a stack word;
     - `0x2cc2bbd` and `0x2cc35d6`: both `self+0xe0`;
     - `0x2cc3985`: `rax`;
     - `0x2cc3999`: `1`.
   - The only store that reaches `[rsp+0x20]` at `0x2cc2949` is `0x2cc16ae`. No stack address below
     `rsp+0x28` is taken after it.
   - `r15` at `0x2cc16ae` has two definitions: `self+0x20` (`0x2cc1651`) and `[rsp+0x760]` (`0x2cc6f86`).
   - The result-pointer slot has one writer, `0x2cc1157` (the entry `rdi`). It has three loads: `0x2cc292f`,
     `0x2cc73ed` and `0x2cc9321`; the last two store tag 2 (`0x2cc73f5`, `0x2cc9329`). No other instruction
     reads the entry `rdi`.
   - The FDE calls the box drop `0x2ca6e30` at ten sites (`0x2cc28f7`, `0x2cc39a1`, `0x2cc41bc`, `0x2cc4482`,
     `0x2cc4896`, `0x2cc626b`, `0x2cc7915`, `0x2cc79a7`, `0x2cc7e2b`, `0x2cc7ed2`) and the sub-future drop
     `0x2c826a0` at two (`0x2cc12ab`, `0x2cc7ee9`). The walk makes only the call at `0x2cc12ab` (Evidence 1).
     `0x2cc28f7` is the enum drop's, which the derived guard skips. `0x2cc39a1` lies in the other arms' region
     (Evidence 8). No explored off-walk path reaches any of the others.
4. Parent `0x2cbbbe0` Ready path. The walk runs from `0x2cbc4a2` to `0x2cbdb13`. Branch `0x2cbc4c1` is taken
   (tag ≠ 2) and branch `0x2cbc53e` falls through.
   - It calls the loader with `rdi = rsp+0x6a0` and `rsi = self+0x68`.
   - It drops the child future with `0x2ca5a00(self+0x68)` at `0x2cbc4e1` (Evidence 5).
   - The walk starts with `r14 = self+0x28`: the only reaching definitions of `r14` at `0x2cbc4a2` are
     `lea r14, [rbx+0x28]` (`0x2cbbc79`, `0x2cbbcf3`), with `rbx` only `mov rbx, rsi` (`0x2cbbc21`). After
     setting the byte `self+0x112a` to 1 (`0x2cbc4fb`), it calls `0x2ca66b0(self+0x28)` at `0x2cbc520`. That
     drop tests `[rdi+0x1102]` = `self+0x112a`. State 0 would release a u32 vector and two reference counts,
     and state 3 would call the child drop `0x2ca5a00(rdi+0x40)` (`0x2ca66c7`, `0x2ca66cb`). The drop walk
     reads 1, derives fall at `0x2ca66c0` and taken at `0x2ca66c5`, and returns with no call and no store.
   - The only calls on the walk whose argument registers point into self are the loader, the child drop and
     `0x2ca66b0`.
   - It copies the 0x3b8-byte result to `rsp+0x2d50`. It passes the byte `self+0x22` and `[box+0x18]` to the
     slot `0x64e7468`; the box here is `[rsp+0x30d0]`, result `+0x380`. The walk continues on a zero return.
   - It copies all 119 words to its own result at `0x2cbc559`, so its result `+0x380` is the loader's. It then
     stores the state byte `self+0x21` (`0x2cbdb10`).
   - The walk names the loader's result words by stack location. Apart from the loader call, no call receives
     either result copy, and none receives the box, directly or by reference.
   - The parent's result-pointer slot has one writer, `0x2cbbc24`, and three loads. The loads at `0x2cbc4c8`
     and `0x2cbdaff` are followed by tag-2 stores (`0x2cbc4d0`, `0x2cbdb07`). No other instruction reads the
     entry `rdi`.
   - The `rax != 0` branch to `0x2cbee73` reaches no result write and no `ret`.
5. Child drop `0x2ca5a00` dispatches on byte `+0x4e`:
   - 0 goes to `0x2ca5aaa`;
   - 3 goes to `0x2ca5a9c`;
   - 4 falls through to `0x2ca5a26`;
   - any other value goes to `0x2ca5bb9`, which is only `add rsp, 0x60`, three pops and `ret`.

   The loader stored 1 there on the walk (`0x2cc9332`). The loader walk's known self bytes are carried into the
   parent walk at the loader call. The drop walk reads 1 at `0x2ca5a0c`, derives fall, fall, taken, and
   returns with no call and no store.
6. Poller `0x2cb6500`. The walk runs from `0x2cb775a` to `0x2cb7a0f`. Branches `0x2cb777e` and `0x2cb77f1`
   are taken; `0x2cb77e8`, `0x2cb77ed` and `0x2cb7953` fall through. `rbx` below is its value at `0x2cb775a`.
   - It calls the parent with `rdi = rsp+0x730` (`lea` at `0x2cb7761`, the only reaching definition) and
     `rsi = rbx+0x1728`.
   - `0x2cb77e8`, `0x2cb77ed` and `0x2cb77f1` test the byte `rbx+0x1749` (`movzx` at `0x2cb77de`) against 4, 3
     and 0. That byte is the parent's state byte: the parent's `rbx` at `0x2cbc4a2` is only its entry `rsi`
     (`0x2cbbc21`), and its walked Ready path ends with `mov al, 1` (`0x2cbc563`) and
     `mov [rbx+0x21], al` (`0x2cbdb10`), so the poller reads 1 at `0x1728 + 0x21`. The walk carries that byte
     from the parent walk into the poller walk and derives fall, fall, taken from the decoded compares, so the
     state-4 arm (`0x2ca66b0(rbx+0x1750)` at `0x2cb7824`) and the state-3 arm do not run.
   - It loads `rbp = [rsp+0xab0]`, which is result `+0x380`.
   - It copies 0xb70 bytes from `rbx+0xb30` to `rsp+0x730`.
   - It calls the selector slot with `rdi = rbp` and `rsi = rsp+0x730`.
   - The only reaching definition of `rbp` at `0x2cb7a09` is `0x2cb77a4`. No call on the walk receives
     `rsp+0xab0` or the box directly. By reference, the slot call `0x2cb7970` (`0x64e7438`, RELATIVE to
     `0x5a6dd30`) gets `rdx = rsp+0x118`, which holds the box (`0x2cb7830`) (Evidence 7).
   - In the twin `0x2aeaef0`, the only definition at `0x2aec3e9` is `[rsp+0x760]` (`0x2aec184`). That is word
     `+0x380` of `0x2af0660`'s result, because `rdi = rsp+0x3e0` (`0x2aec141`) at the call `0x2aec151`.

7. Calls that receive a tracked value by reference (`by_reference` in `facts.json`):
   - `0x2cc12ab`, `0x2c826a0(self+0x50)`: the sub-future holds the box at `+0x90` (`self+0xe0`). The drop
     walk in Evidence 1 runs its state-1 arm, with no call and no store.
   - `0x2cc18f5`, `0x2cbfd10(rsp+0x730, rsp+0xe70)`: `rsp+0xe70` holds the box (stored at `0x2cc165f`).
   - `0x2cc2b8e`, the log call through slot `0x64e0ae8` (RELATIVE to `0x5c9b830`): `rdi` is the template
     `0x43dfbc`, `rsi` the six-entry argument array at `rsp+0x140`, and `rcx = rsp+0x730`. Entry 4 is
     `rsp+0xa0`, which holds `self+0x50`, and entry 5 is `rsp+0x730`, which holds the box; both use the
     formatter `0x25fff90`. Entry 3 is `rsp+0x690` with formatter `0x2600490`. It reaches the box only if that
     object is longer than 0xa0 bytes.
   - `0x2cb7970` in the poller (above).

   `verify.py` scans each of these callees over its whole CFG. The scan follows the received pointers and the
   pointers loaded from them through registers, frame slots (exact frame addresses) and `memcpy`. A call
   "may receive" a tracked value when an argument register holds one, or holds a frame address at most 0x400
   bytes below a slot that holds one; the scan does not know arity, so stale registers count.

   | call | callee | received | writes, stores, returns, other uses | calls that may receive one (not followed) |
   | --- | --- | --- | --- | --- |
   | `0x2cc18f5` | `0x2cbfd10` | `rsi` → box | none | `0x451d490` (`rcx = box+0xd88`), `0x22bd170`, `0x2af6580`, `0x5acfd40`, `0x5ad0110`, `0x2ca03a0`, slot `0x64e5be8` |
   | `0x2cc2b8e` | `0x5c9b830` | `rsi` → array → box or `self+0x50`; `rcx` → box | none | `0x5c9b5d0`, slot `0x64e7368` |
   | log entry 3 | `0x2600490` | `rdi` → object | none | slot `0x64df6f0` |
   | log entries 4, 5 | `0x25fff90` | `rdi` → box or `self+0x50` | none | slot `0x64df6f0` |
   | `0x2cb7970` | `0x5a6dd30` | `rdx` → box | none | `0x4e4a740`, slots `0x64e0990` and `0x64df4a0` |

   - Within these five functions no instruction writes through a received pointer or a pointer loaded from
     one, stores one outside the frame, or returns one. Every other instruction that reads one is modelled.
   - `0x2cbfd10` copies 0x90 bytes from its frame to its `rdi` at `0x2cbffd1`; no copied slot holds a received
     value.
   - In `0x5a6dd30`, the call through the deallocator slot `0x64df4a0` (`0x5a6dece`) frees `rdi = [rsp+0x18]`,
     which carries no received value. It is listed only for `rsi`.
   - The formatters store their `rdi` in their own frame and pass its address to the slot `0x64df6f0`.
   - With a 0x1000-byte window and four hops, the loader walk also lists `0x2cc1827`, `0x2cc1890`, `0x2cc2324`,
     `0x2cc23c9`, `0x2cc243e` and `0x2cc281f` (`wide_window`). Each row uses an offset above 0x400 bytes or a
     fourth hop. Those calls were not analysed.
8. The other side of the stated branches (`off-walk` in `facts.json`). Of the 30 stated outcomes, six are
   derived: the poller's three state branches from the tracked byte, and `0x2cc1483`, `0x2cc151d` and
   `0x2cc28d8` by execution. For each of the other 24, `verify.py` takes the successor the walk does not take
   and collects the CFG region from there up to the instructions where it meets the walk again. It explores
   every path through a region of at most 200 instructions from a copy of the walk's state at the branch. A
   path ends when it meets the walk, returns, traps or jumps indirectly, or on a third visit to one address.
   On each path it records the calls that receive a tracked value, directly or by reference as on the walk, and
   the words that held the box at the branch and hold something else at the end.
   - 21 regions are explored, with 1 to 18 paths each. None contains a call to `0x2ca6e30`, `0x2c826a0`,
     `0x2ca5a00` or `0x2ca66b0`, and on no path does a word that held the box hold something else.
     - Seven end only in `ud2`: `0x2cc16b9`, `0x2cc22e1`, `0x2cc236a`, `0x2cc23dc`, `0x2cc2570` and `0x2cc27f9`
       in the loader, and `0x2cbc53e` in the parent.
     - `0x2cb777e` (the poller) ends in `ret` at `0x2cbb7e8`.
     - The other 13 meet the walk again. `0x2cc16b3`, `0x2cc1910` and `0x2cc1aad` can also reach `ud2`.
       `0x2cc1910` has paths cut at a third visit to `0x2cc2220` or `0x2cc22b0`.
   - Calls that receive a tracked value in an explored region:
     - `0x2cc1aad` falls through when `cmp dword [rax+0x10e8], 1` is equal. Its region writes fields of the
       box through `r14` (among them `+0x10`, `+0x18`, `+0x20`, and `+0x10e8 = 0`), calls the log slot and the
       deallocator slot, and calls `0x2754c70` and slot `0x64e4f08` (RELATIVE to `0x3c374e0`) with
       `rdi = box+0xd88`, `0x2754e50` with `box+0xed8`, and slot `0x64e4f10` (RELATIVE to `0x3bec320`) with
       `box+0x40c0`. It meets the walk at `0x2cc1cfd`. These calls receive interior pointers of the box, not a
       word that holds it. They were not followed.
     - `0x2cbc53e`, the parent's `rax != 0` side, passes the loader result `rsp+0x6a0` to `0x2b7b7a0` and slot
       `0x64df6b8` (RELATIVE to `0x1680e80`) and ends in `ud2` at `0x2cbf001`.
     - `0x2cb7953` (`jne` on the word `0x64f01d8`) stores `rsp+0x3e0` at `rsp+0x730` and calls slot `0x64df9f0`
       (RELATIVE to `0x5c87d50`) with `rdi = 0x64f01d8` and `rdx = rsp+0x730`. The by-reference row is the box
       word at `rsp+0x730+0x380`, 0x380 bytes past the argument. The region meets the walk at `0x2cb7959`.
   - The three largest regions are the other sides of `0x2cc1d19` (1,453 instructions), `0x2cc29d1` (1,525)
     and `0x2cc2be3` (1,520). They are the other arms and are not explored path by path. Each reaches the join
     `0x2cc1295` and contains the other tag and payload definitions there (`0x2cc35d6`, `0x2cc376f`,
     `0x2cc3958`, `0x2cc3985`, `0x2cc3999`, `0x2cc3beb`) and the box drop call `0x2cc39a1`. So, unlike the 21
     explored regions, these three free the box and rejoin the walk. `verify.py` follows every path through
     that call, over the loader's whole CFG (`arm drop` in `facts.json`):
     - `0x2cc39a1 call 0x2ca6e30` has `rdi` only from `0x2cc399e mov rdi, r14`, `r14` only from
       `0x2cc37a2 mov r14, [rdx+0xe0]`, and `rdx` only from `0x2cc3797 mov rdx, [rsp]`. At `0x2cc3797`,
       `0x2cc3954`, `0x2cc39ef` and the dispatch, the only store that reaches `[rsp]` is `0x2cc1171 mov [rsp], rsi`
       (self). Of the two `self+0xe0` writers, only the box store `0x2cc19f4` can reach `0x2cc37a2`. The call
       frees the 0x42c8-byte box (Evidence 1).
     - The tag `rbp` at `0x2cc39a1` has one reaching definition, `0x2cc3958 mov rbp, [rax+0xf8]`, with `rax`
       only from `0x2cc3954 mov rax, [rsp]`. The 21 instructions from the call to `0x2cc39fe` write no `rbp`
       and leave only to the join (`0x2cc39f8 jne 0x2cc1295`) or to `0x2cc9321` (tag 2 into the result, state 3).
       So every path through the box drop reaches the join with `rbp = [self+0xf8]`.
     - `[self+0xf8]` is a length (inferred from the rows): `0x2cc396b..0x2cc3991` copy `[self+0xf8]*4` bytes
       from the buffer `[self+0xf0]` into a new allocation (the payload `0x2cc3985`, or `ebx = 1` when the
       length is 0), and `0x2cc39b1..0x2cc39cb` free `[self+0xe8]*4` bytes of `[self+0xf0]`, with `r12` only
       from `0x2cc3847 lea r12, [rax+0xe8]`. That is a vector of 4-byte elements with capacity at `self+0xe8`.
     - **Assumption** (not derived from the bytes): that length is at most `isize::MAX / 4` =
       `0x1fffffffffffffff`, as for any Rust vector of 4-byte elements, so its bit 63 is clear. The code at
       `0x2cc396b` computes `rbp*4` with no overflow check, which fits that bound, but does not prove it.
     - `verify.py` executes the decoded compare `0x2cc39de..0x2cc39f8` and the dispatch on the tags 0, 1,
       0x10, `0x1fffffffffffffff` and `0x7fffffffffffffff`. Each goes to the join (`0x2cc39f8` taken), and the
       dispatch gives index 2 and falls through `0x2cc1483` to `0x2cc1489`. The walk takes `0x2cc1483` to the
       fresh arm `0x2cc1649`. The join stores the tag at `0x2cc129c`, the only `self+0x18` writer, and no path
       from `0x2cc12a0` reaches `0x2cc129c` again before the dispatch.
     - Under the assumption, then, a path that frees the box at `0x2cc39a1` leaves the walk at the dispatch
       on index 2 ("stale"). What that arm stores at result `+0x380` is not traced here. If the tag could be
       `2^63+1`, that path would follow the walk, and `result+0x380` would be the copy allocated at
       `0x2cc3985` while the box is already freed.

Controls (`facts.json`): fifty-six patches each break a claim. Four of them change a run of bytes; the others
change one byte. They cover:
- the box store and its fresh-arm read;
- the fresh tag;
- the payload store and load;
- the result-slot store and load, and the result field;
- the dispatch condition, its compare immediate, default index, sign constant and `lea` displacement, the
  logged copy's default index, the name-table base and both table scales;
- the parent's copy size and source, and the child drop's state compare;
- the poller's box load, `rdi` register and parent `rsi`;
- the twin's parent-result address;
- the parent's Ready state value, the poller's state-byte address and its first state compare;
- the sub-future state the fresh arm stores (`0x2cc2bdb` 01->03), the sub-future drop's freeing state
  (`0x2c826aa` 03->01), the join's `rdi` register (`0x2cc12aa` e7->ff, `rdi = self`), the parent's wrapper
  state and the wrapper drop's compare, and both seed definitions;
- receipt (each must break "receives directly"): `rsi = [rsp+0xe70]` at `0x2cc18f5` and `rdx = [rsp+0x118]`
  at `0x2cb7970` (the box, `lea` → `mov`), the result copy at `0x2cc293a` called through another slot (the
  result), and `0x2cc12aa` (self);
- receipt by reference (must break "receives by reference"): `rdi = rsp+0x78` at `0x2cb7970`, below the box
  slot `rsp+0x118`;
- the escape scans: a store into the box in `0x2cbfd10` (`0x2cbfd2b`) and through the box slot pointer in
  `0x5a6dd30` (`0x5a6e035`) must break "escape writes"; storing the received pointer outside the frame in
  `0x5c9b830` (`0x5c9b83d`), `0x2600490` (`0x26004a5`) and `0x25fff90` (`0x25fffa5`) must break "escape
  stores";
- the other legs of the escape scans:
  - in `0x2cbfd10`, the memcpy size `0x2cbffca` 90->e0: the memcpy at `0x2cbffd1` then also copies the frame
    slot that holds `box+0xd88` (stored at `0x2cbfdff`) to its `rdi`. It must break "escape stores";
  - `0x2cbffe4` 4889d8->4c89e8 (`mov rax, r13`): `0x2cbfd10` returns the box. It must break "escape stores";
  - `0x2cbffce` 4889df->4c89ef (`mov rdi, r13`): the memcpy at `0x2cbffd1` writes into the box. It must break
    "escape writes";
  - in `0x5c9b830`, `0x5c9b859` 84c0->01d8 (`add eax, ebx`): an unmodelled read of the argument array. It
    must break "escape uses";
- the enum drop (must break "enum drop"): `0x2cc28d8` 7c->7d (`jge`) and `0x2cc28d4` 02->01 (threshold
  `2^63+1`). Under either, the fresh tag reaches the box drop call `0x2cc28f7` with `rdi` = the box;
- the off-walk audit (must break "off-walk"): `0x2cc2ba5` d8->30 (the deallocator call `0x2cc2bab` on the
  other side of `0x2cc2b9f` gets `[rsp+0x730]`, the box), `0x2cc3c51` d0->30 (the call `0x2cc3c5a` on the other
  side of `0x2cc1334` gets `rdx = rsp+0x730`, which holds the box) and `0x2cc1a1c` 8b->89 (the other side of
  `0x2cc1a0e` overwrites the box word `self+0xe0`);
- the arm drop (must break "arm drop"): `0x2cc3999` bb->bd (`mov ebp, 1`, a second tag definition reaches
  `0x2cc39a1`), `0x2cc39ef` 4c8b3c24->488b2c24 (`mov rbp, [rsp]` between the call and the join), `0x2cc39f9`
  85->84 (`je`: a length tag goes to `0x2cc9321`, not the join) and `0x2cc1479` 48->49 (`cmovns` in the
  dispatch: a length tag selects the fresh arm `0x2cc1649`).

## Results and limitations

- Traced along the stated paths:
  1. The box from the materializer call `0x2cc19ea` goes to `self+0xe0`.
  2. It then goes to `self+0x20`, with the tag "fresh".
  3. It then goes to `[rsp+0x20]` and to loader result `+0x380`.
  4. It then goes to parent result `+0x380`, then to the poller's `rbp`, and then to the selector's `rdi`.
- This answers the open question: yes, on the "fresh" arm. The other arms free the box at `0x2cc39a1` and
  rejoin at the join; that they then leave the walk at the dispatch rests on the length assumption below.
  - `RE-010-node115-agent-tracker-selector-clone` shows that the selector gives `0x548ce30` a fresh box whose
    tracker holds `0x55ea030`'s per-map results for the selector `rdi`'s `+0x3af0+0x48k`.
  - `RE-010-node115-agent-tracker-restore-link` covers A `+0x3af0` to B `+0x4660`.
  - Together, on this arm the layout-B AgentTracker at `+0x4660` is computed from the restored box's tracker.
    It does not hold the restored words themselves.
- The "network upgrade" arm reads the same `self+0x20`, but its tag source (`0x2cc376f`) and payload
  (`0x2cc35d6`) were not walked here.
- Assumptions:
  - Callees return normally, preserve callee-saved registers, and write only inside the objects their
    arguments point to. The three drops that receive a pointer into their caller's state are walked instead
    (Evidence 1, 4 and 5). The five functions that receive a tracked value by reference are scanned one level
    deep. The calls they make are not followed: they are assumed not to free, replace or keep the box
    (Evidence 7).
  - Receipt by reference is checked over words the walk has stored, within 0x400 bytes and three hops.
  - Of the 28 branch outcomes outside the dispatch, the poller's three state branches are derived from the
    tracked state byte and the enum drop's `0x2cc28d8` by execution. The other 24 are stated, not proven
    feasible together. The other sides of 21 are explored path by path (Evidence 8). The other 3 are the
    other arms: only their paths through the box drop call `0x2cc39a1` are followed, to the dispatch. The
    calls on the explored sides are not followed, and paths are cut at a third visit to one address.
  - The vector length `[self+0xf8]`, which those paths deliver to the join as the tag, is at most
    `isize::MAX / 4` (only its bit 63 matters). This is assumed, not derived (Evidence 8).
  - Async state machines are traced within one invocation. Across invocations, the census shows only that
    `self+0xe0` has no other writer that reaches the fresh-arm read.
- Not shown:
  - which arm a given run takes (what makes the state "fresh");
  - the `[rsp+0x760]` result source used by the "stale" and "missing" arms;
  - the twin chain beyond its first hop.
- No component gate is requested. All four `l1-shared` gates stay false.

## Corrections

Review of `da2751c442`:
- Finding 1. The commit subject and the scope said that the other sides of the 24 stated branches free or
  move no box that rejoins the walk. That is false for 3 of them, `0x2cc1d19`, `0x2cc29d1` and `0x2cc2be3`.
  Their regions (the other arms) free the box at `0x2cc39a1` (`rdi = r14 = [self+0xe0]`, loaded at
  `0x2cc37a2`) and reach the join `0x2cc1295`. The off-walk expectation only required those regions to
  contain that call. `verify.py` now follows every path through the call to the join and into the dispatch
  ("arm drop", Evidence 8). The tag on those paths is the vector length `[self+0xf8]` (`0x2cc3958`). Under
  the stated assumption that it is at most `isize::MAX / 4`, the dispatch selects index 2, not the fresh arm.
  Four controls must break "arm drop". The scope, Evidence 8 and the assumptions now say this. The fresh-arm
  conclusion holds only under that assumption.

Review of `32178c036d`:
- Finding 1. The walk stated the outcome of `0x2cc28d8` (taken), the guard of the box drop call
  `0x2cc28f7(rdi = [self+0x20])`, and the README did not mention that call. The patches `0x2cc28d8` 7c->7d
  and `0x2cc28d4` 02->01 make the binary free the box and still passed every expectation. `verify.py` now
  executes the decoded enum drop from the walk's state (Evidence 1), records the loader's drop call sites in
  the census (Evidence 3), and audits the other side of the 24 stated branches that are not derived
  (Evidence 8). Both patches are controls that must break "enum drop", and three more must break "off-walk".
  The conclusions are unchanged.
- Finding 2. Four detection legs of the escape scan had no control: a return of a received value, a memcpy
  that copies a held value out of the frame, a memcpy into a held pointer, and an unmodelled read. A copy of
  `verify.py` with any one of them disabled still passed. The README also said the controls covered three
  escape checks, but none had to break "escape uses". The four patches the review constructed are now controls
  (Controls, the other legs of the escape scans). Three of them change a run of bytes, which `PATCHES` now
  allows. In `uses()`, four copies replace `elif levels(copied):` (the memcpy store), the return test
  `if reaching(held.get("rax", set())):` or `if levels(dst):` (the memcpy write) with a false test, or drop the
  general `unmodelled` event. Each copy passed before this change and now stops with "patch control not
  detected" on its control.

Review of `9fcbf4d04a` (the first version of this packet):
- Finding 1. Evidence 1 said that no call on the walk receives self. The walk had started with `r12`
  unseeded, so the call `0x2c826a0` at `0x2cc12ab` showed `rdi = in:r12`, though `r12` is `self+0x50`. In
  state 3 that drop would free the box. `verify.py` now seeds `r12` (and the parent's `r14`, which hid the
  same kind of call to `0x2ca66b0` at `0x2cbc520`) from a reaching-definition census, and walks the drops
  with the state bytes the callers store (Evidence 1, 4 and 5).
- Finding 4. The receive checks had no positive control: a copy of `verify.py` whose detector ignored symbolic
  values (the box, self and the result are all symbolic) still passed. They also missed three calls that
  receive the box through a stack word. `verify.py` now checks receipt by reference and scans the callees
  that can be reached that way (Evidence 7). Ten new controls must break a named check. A scratch copy whose
  detector ignores symbolic values, or that drops either detector, the escape stores, or the escape writes
  and stores, now fails.
- Finding 3. The dispatch check hard-coded the index formula, the threshold and the table scales and read
  only mnemonics and condition codes from the bytes, so six one-byte patches of those operands went
  undetected. `verify.py` now executes the decoded instructions and the decoded table reads (Evidence 2), and
  those six patches are controls.
- Finding 2. The poller path stated `0x2cb77e8` taken, which runs the state-4 arm and its call `0x2ca66b0` at
  `0x2cb7824`. The tested byte is the parent's state byte, which the walked Ready path sets to 1, so that path
  was infeasible. The path now falls through `0x2cb77e8` and `0x2cb77ed` and takes `0x2cb77f1` to `0x2cb7830`,
  and `verify.py` derives those three outcomes (Evidence 6). The selector arguments are unchanged.

Next question: what does the `[rsp+0x760]` source at `0x2cc6f86` hold? It is filled by the memcpy chain
`rsp+0x1dd0` → `rsp+0x1d40` → `rsp+0x738` (copied at `0x2cc6f5f`). Is it another restored or fetched layout-A
box, and does its tracker reach the selector the same way?
