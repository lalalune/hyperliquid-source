# RE-008: is node #115's link-staking map part of the live engine record, and does the writer chain update it in place?

- Component ID: `staking` (issue #3928). This answers the next step left by
  [RE-008-node115-apply-block-height-order](../RE-008-node115-apply-block-height-order/README.md): the begin step and
  the dispatch mutate the record `[engine+0x450]` in place, so does the link-staking map (`exchange +0x40a0` in
  [RE-010-node115-link-staking-wrapper](../RE-010-node115-link-staking-wrapper/README.md)) lie inside that record, and
  does the writer chain from the dispatch edge `0x5489ea6` update it in place?
- Target: node #115 `artifacts/node/115/hl-node`, 105,896,032 bytes, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The imported `Image` checks size and digest.
- Claim status: instruction bytes, FDE extents, LSDA call-site rows, jump tables, `R_X86_64_RELATIVE` relocations,
  the register-flow values at call sites, reaching definitions, CFG reachability and string bytes are observations.
  "engine", "record", "dispatch", "router", "handler", "prerequisite", "finalize core", "request core", "writer",
  "map", "action word" and "layout A/B" are labels taken from the packets cited here. The binary was not executed.
- Reused code: `CFG`, `Flow` (register flow; `REC` = the record `[engine+0x450]` points to), `reaching_defs`,
  `require` and `Image` are imported from
  [RE-008-node115-apply-block-height-order/verify.py](../RE-008-node115-apply-block-height-order/verify.py), which
  imports `Image` from [RE-008-node115-link-staking-second-write-exits/verify.py](../RE-008-node115-link-staking-second-write-exits/verify.py).
  This packet adds jump-table edges (`TCFG`), a frame-by-frame flow along the chain, a pointer-to-record value for the
  encoders (`PFlow`), stack-word reaching definitions for the router's action word and the checks below.
- Revision (review of `de2a2a5fb8`): the first version routed the chain through `0x5605ee0`'s own router call
  `0x56092d9`. That call passes the constant action word `0xbf`, which never selects the link-staking arm (section 2).
  The chain now runs through `0x5601be0` and `0x55f4d60`; the `action_word` check rejects the old row. The answer is
  scoped to layout A, and the layout-B callers are listed (sections 5 and 6).

## Answer

Yes to both, for layout A: the record that apply `0x5a04e40` passes to the dispatch `0x54897e0`
(RE-008-node115-apply-block-height-order) and that the whole-state encoder `0x5480950` serializes. There the map is the
32-byte value at record `+0x40a0..+0x40c0`, which that encoder writes as `staking_link_tracker`. Every frame from
the dispatch edge to the writer passes the live record pointer, not a copy, and the writer stores the map value
through it. Layout B is the expanded record of
[RE-009-node115-state-writer-layout-pair](../RE-009-node115-state-writer-layout-pair/README.md), with `0xb70` bytes
inserted at `+0x7c0`. It keeps the same map at `+0x4c10`: its callers pass record `+0x4c10` to the same two cores,
and its encoder `0x5481900` passes record `+0x4c10` to the same field encoder. The layout-B chain from its apply body
to those callers is not followed here.

### 1. The chain passes the live record pointer (checks `chain_targets`, `edge_args`, `map_offset`)

The flow starts in the dispatch `0x54897e0` with `rsi = &engine.record_slot` (as apply calls it). The dispatch loads
the record (`r12 = [rsi]`, `0x54897fb`). Each later frame starts with the value its incoming edge passes. At every
edge the argument register holds a record pointer on all paths:

| Edge (frame -> callee) | Argument at the call |
| --- | --- |
| `0x54897e0` -> `0x5605ee0` at `0x5489ea6` (and `0x548a3ad`) | `rsi = [rsp+8]` = record |
| `0x5605ee0` -> `0x5601be0` at `0x56095cd` (one element of the action array, section 2) | `rsi = r13` = record |
| `0x5601be0` -> `0x55f4d60` at `0x5601c76` | `rsi = r12` = record |
| `0x55f4d60` -> router `0x54a3a00` at `0x55f50b4` and `0x55f5281` | `rsi = r14` = record |
| router -> handler `0x54f56c0` at `0x54a3dbc` | `rsi = r13` = record (93 router calls get the record in an argument register) |
| handler -> slot `0x64e7a80` (RELATIVE `0x469fe90`, finalize core) at `0x54f5d28` | `rsi = r15` = record `+0x40a0` (`add r15, 0x40a0` at `0x54f5ceb`) |
| handler -> prerequisite `0x5611bd0` at `0x54f5eff` | `rsi = r15` = record |
| prerequisite -> slot `0x64e7f20` (RELATIVE `0x469fa60`, request core) at `0x5611d3c` | `rsi` = record `+0x40a0` (`add rsi, 0x40a0` at `0x5611d32`) |
| finalize core -> writer `0x3ce1080` at `0x46a0288` and `0x46a02b6` | `rsi = r13` = record `+0x40a0` |
| request core -> writer at `0x469fe49` | `rsi = r13` = record `+0x40a0` |

`0x5605ee0` dispatches through four tables (`0x927e24`, `0x927e38`, `0x927e4c` twice, 5 entries each) and the router
through one (`0x92688c`, 92 entries); their targets are CFG edges. The frames also store into the record itself
(`records.json`, `frames`): for example `0x55f4d60` stores record `+0x50` (`0x55f526c`) and sets byte `+0x78` to 1
before its router call `0x55f5281` (`0x55f5270`), then clears it (`0x55f5286`).

### 2. Only action word `0x91` reaches the handler, and the chain's word is loaded (check `action_word`)

The router keeps its incoming `rcx` in `r15` (`0x54a3a11`) and loads the qword `[r15]` (`0x54a3a6a`). It indexes its
table with `word - 0x86`, or with `0x14` when the word is below `0x86` (`sub rax, 0x86` at `0x54a3a6d`, `cmovae` at
`0x54a3a78`, `jmp` at `0x54a3a8a`). Of the 92 entries, only entry 11 (`0x54a3dac`) reaches the handler call
`0x54a3dbc`, so the handler runs only for word `0x91`. That arm passes the handler the word address `+ 8`.

Both router calls in `0x55f4d60` pass its incoming `rcx`, which `0x5601be0` passes on unchanged from `0x5605ee0`'s
call `0x56095cd`, where `rcx = rsp+0x1a08`. On the paths to that call the only write of `[rsp+0x1a08]` is
`0x5609570` (`mov [rsp+0x1a08], rax`). Its `rax` comes from `0x5609533` (`mov rax, [rbx-0x128]`), the first qword of
the current `0x128`-byte element of the array `0x5605ee0` walks (`add rbx, 0x128` at `0x5609518`; word `0xe2` branches
away at `0x5609540`). The chain's word is therefore loaded data, not a constant. Which actions the array holds is not
shown here.

The only other router call in the chain frames is `0x5605ee0`'s own `0x56092d9`. Its `rcx = rsp+0x8e0`, and the only
write of that word is `mov qword ptr [rsp+0x8e0], 0xbf` (`0x560922e`): word `0xbf`, table entry `0x39`. The check
requires each chain router call's word not to be a constant other than `0x91`, and every other router call in a chain
frame to pass such a constant. A definition is a store the flow resolves to an overlapping stack address, or a call
that receives a stack pointer at or below the word.

### 3. The handler splits the two modes on payload byte `+0x3d` (check `mode_split`)

In `0x54f56c0`, `cmp byte ptr [rcx + 0x3d], 0` (`0x54f5ce1`) falls into `je 0x54f5ec9` (`0x54f5ce5`). On the FDE CFG the
finalize call `0x54f5d28` is unreachable without the not-taken edge (byte nonzero), and the prerequisite call `0x54f5eff`
is unreachable without the taken edge (byte zero). This matches the mode split of
[RE-010-link-staking-state-115](../RE-010-link-staking-state-115/README.md). The prerequisite reads record `+0xfb0`,
`+0xfb8` and `+0xfc0` and passes record `+0xfb0` to the compact lookup `0x4556850` (`0x5611cd3`) before the request core.

### 4. The writer stores the map value through that pointer (check `writer_header_stores`)

With `rsi = record + 0x40a0`, every store in `0x3ce1080` whose base the flow resolves to the record lands inside
`+0x40a0..+0x40c0`, and together they cover all 32 bytes:

| Path | Stores (site: record offset, width) |
| --- | --- |
| normal | `0x3ce10cf`: `+0x40a8`, 8; `0x3ce10d8`: `+0x40b8`, 8; `0x3ce11d6`: `+0x40a0`, 8; `0x3ce11da`: `+0x40a8`, 8; `0x3ce11df`: `+0x40b0`, 8; `0x3ce11e8`: `+0x40b8`, 8; `0x3ce123e`: `+0x40a0`, 8; `0x3ce124b`: `+0x40a8`, 8; `0x3ce1257`: `+0x40b0`, 16; `0x3ce13b3`: `+0x40a0`, 8; `0x3ce13bf`: `+0x40b8`, 8; `0x3ce13cb`: `+0x40a8`, 16 |
| only after the landing pad of the call `0x3ce11c6` (pad `0x3ce158e`) | `0x3ce158e`: `+0x40a0`, 8; `0x3ce1592`: `+0x40a8`, 8; `0x3ce1597`: `+0x40b0`, 8; `0x3ce15a0`: `+0x40b8`, 8 |

The writer also passes the same pointer to `0x4559130` (`0x3ce1208`) and `0x4546140` (`0x3ce1317`). In the finalize and
request cores no store whose base the flow resolves goes to the record; they reach the map through the writer.

### 5. The whole-state encoders serialize the same offsets (check `snapshot_field`)

`0x4e4b860`, the last frame of the snapshot path that
[RE-008-node115-panic-window-readers](../RE-008-node115-panic-window-readers/README.md) follows from `state = [ctx+0x450]`,
stores its state argument at `[rsp+0xc8]` (`0x4e4b892`) and calls the encoder `0x5480950` with `rsi = rsp+0xc8`
(`0x4e4b8de`). The encoder loads that word (`mov r15, [r15]`, `0x54809c1`) and calls the field encoder `0x5675030` with
`rdx = record + 0x40a0` (`0x54813c6`). The field encoder passes the 20-byte key at `0x929880`, `staking_link_tracker`,
to `0x57cf860` (`0x5675053`) and tail-calls `0x5363e30` with `rsi = record + 0x40a0` (`0x567506c`). This agrees with row 57
of [RE-009-state-encoder-layout-115](../RE-009-state-encoder-layout-115/README.md) (`exchange.staking_link_tracker`,
`lea rdx, [r15 + 0x40a0]`), now tied to the record the writer chain holds.

The layout-B twin encoder `0x5481900`, given the same kind of argument, calls the same field encoder with
`rdx = record + 0x4c10` (`lea rdx, [r15+0x4c10]` at `0x5482369`, call `0x5482376`). Its two call sites (`0x4e4b480`,
`0x50dec72`) are not followed here.

### 6. Every caller of the two cores passes `+0x40a0` or `+0x4c10` (check `slot_callers`)

Every static reference to the two slots is a call. The flow runs each caller from its own entry, with each argument
register marked, and the sites and frames equal the caller lists of RE-008-node115-link-staking-second-write-exits:

| Slot (core) | Call site | Frame | `rsi` at the call | Layout |
| --- | --- | --- | --- | --- |
| `0x64e7a80` (finalize `0x469fe90`) | `0x2c1d3a8` | `0x2c1d070` | `rsi + 0x40a0` | A |
| | `0x2cf8e45` | `0x2cf8e00` | `rcx + 0x40a0` | A |
| | `0x54f5d28` | `0x54f56c0` (this chain) | `rsi + 0x40a0` | A |
| | `0x552c638` | `0x552bfd0` | `rsi + 0x4c10` (`add r15, 0x4c10` at `0x552c5fb`) | B |
| | `0x58c0725` | `0x58c06e0` | `rcx + 0x4c10` (`add rcx, 0x4c10` at `0x58c06f5`) | B |
| | `0x58c0815` | `0x58c07d0` | `rcx + 0x40a0` | A |
| `0x64e7f20` (request `0x469fa60`) | `0x2c787ac` | `0x2c78640` | `rsi + 0x40a0` | A |
| | `0x5611b8c` | `0x5611a20` | `rsi + 0x4c10` (`add rsi, 0x4c10` at `0x5611b82`) | B |
| | `0x5611d3c` | `0x5611bd0` (this chain) | `rsi + 0x40a0` | A |

`0x4c10 - 0x40a0 = 0xb70`, the layout-B insertion. Only the two "this chain" callers are tied to the record of
section 1. That the other seven receive a record, and which apply body reaches them, is not established here.

### Consequence (inference)

The finalize core's two writer calls (trading row -> `(1, staking)`, then staking row -> `(2, trading)`,
RE-010-link-staking-state-115) change `exchange.staking_link_tracker` inside the live layout-A record, after the begin
step has advanced that record's height and time (apply-order packet). A reader that serializes the record after the first
write and before the second would see a half-finalized link. Whether any reader can run in that interval (the writer
holds the exclusive lock; allocation failure aborts, RE-008-node115-link-staking-second-write-exits) is not established
here.

## Reproduce

From the repository root (Python 3.12.3, Capstone 5.0.7):

```
python3 research/work-items/RE-008-node115-link-staking-map-in-record/verify.py
```

It recomputes every fact, compares the result with [records.json](records.json) and runs the controls. Run time is
about 33 s; peak RSS is about 3.3 GB. `--write` regenerates `records.json`. [offline.log](offline.log) records the run.

## Controls

Each control mutates bytes in memory and must be rejected by the check named here, which `records.json` records.
`verify.py` also fails if a named check has no control.

| Control | Rejected by |
| --- | --- |
| router call `0x54a3dbc` retargeted to `0x54f5f60` | `chain_targets` |
| router call `0x55f5281` retargeted to the layout-B router `0x54a2f90` | `chain_targets` |
| addend of the `0x64e7a80` relocation set to `0x469fa60` | `chain_targets` |
| first entry of the router table `0x92688c` set to 0 (leaves the FDE) | `jump_tables` |
| dispatch edge reload `mov rsi, [rsp+8]` at `0x5489e9f` turned into `[rsp+0x10]` | `edge_args` |
| `mov rsi, r12` at `0x5601c67` turned into `mov rsi, r15` | `edge_args` |
| `mov rsi, r15` at `0x54f5d25` turned into `mov rsi, r14` | `edge_args` |
| `add r15, 0x40a0` at `0x54f5ceb` turned into `0x40a8` | `map_offset` |
| `add rsi, 0x40a0` at `0x5611d32` turned into `0x40a8` | `map_offset` |
| element load `mov rax, [rbx-0x128]` at `0x5609533` turned into `mov eax, 0xbf` (chain word constant) | `action_word` |
| `0x5605ee0`'s word store at `0x560922e` given `0x91` (its router call could reach the handler) | `action_word` |
| router base `sub rax, 0x86` at `0x54a3a6d` turned into `0x87` (handler arm becomes word `0x92`) | `action_word` |
| router table entry 12 set to the handler arm `0x54a3dac` | `action_word` |
| mode byte `+0x3d` at `0x54f5ce1` turned into `+0x3e` | `mode_split` |
| `je` at `0x54f5ce5` turned into `jne` | `mode_split` |
| reviewer control R4: `jne 0x54f5ceb; nop` written at `0x54f5ec9` (the zero arm can reach the finalize call) | `mode_split` |
| writer store `0x3ce15a0` moved to `+0x20` (past the value) | `writer_header_stores` |
| writer store `0x3ce10cf` moved to `-0x8` (below the value) | `writer_header_stores` |
| `lea rsi, [rsp+0xc8]` at `0x4e4b8d3` turned into `[rsp+0xc0]` (the height copy) | `snapshot_field` |
| encoder field address `lea rdx, [r15+0x40a0]` at `0x54813b9` turned into `0x40a8` | `snapshot_field` |
| key length `0x14` at `0x5675048` turned into `0x13` | `snapshot_field` |
| layout-B encoder field address `lea rdx, [r15+0x4c10]` at `0x5482369` turned into `0x4c18` | `snapshot_field` |
| layout-B request caller `add rsi, 0x4c10` at `0x5611b82` turned into `0x4c18` | `slot_callers` |
| one ELF byte flipped | SHA-256 |

R4 is the only control that reaches `mode_split`'s two reachability tests (the other two stop at the compare and the
branch). With both tests replaced by a vacuous edge, R4 is no longer rejected (`offline.log`).

## Limitations and next step

- The register flow follows `mov`, `lea`, `add`/`sub` of immediates and spilled stack words. It assumes callees keep
  callee-saved registers and do not rewrite the caller's stack words (the dispatch edge reloads the record from
  `[rsp+8]`; the encoder input is a stack word of `0x4e4b860`). Stores whose base it does not resolve could alias the
  record or the action word: dispatch 16, `0x5605ee0` 29, `0x5601be0` 5, `0x55f4d60` 20, router 8, handler 26,
  prerequisite 6, finalize core 15, request core 18, writer 8.
- The action-word definitions also assume a callee writes only at or above a stack pointer it receives. `action_word`
  shows that the chain's word is loaded from the action array, not that the array ever holds word `0x91`.
- Jump tables are read from index 0 until an entry leaves the FDE or reaches the next table of the function; the
  bounds checks are not used. Extra entries can only add paths, which can only remove register facts.
- The binding of `0x4e4b860`'s argument to the record rests on RE-008-node115-panic-window-readers; it is not re-derived here.
- Writes into the map's heap storage are not record words, and the writer's callees (`0x4546140`, `0x4559130`,
  `0x3dc74f0`, `0x3909130` and the tree insertion) are not followed. What the landing-pad stores restore is read from
  the disassembly only (they store the same registers `r15`, `r14`, 0, `rbx` as `0x3ce11d6..0x3ce11e8`).
- Layout B and the other callers: section 6 lists all six finalize-slot callers (`0x2c1d070`, `0x2cf8e00`,
  `0x54f56c0`, `0x552bfd0`, `0x58c06e0`, `0x58c07d0`) and all three request-slot callers (`0x2c78640`, `0x5611a20`,
  `0x5611bd0`) with their offsets. Only `0x54f56c0` and `0x5611bd0` are on the chain checked here. The layout-B chain
  (its apply body, dispatch and router down to `0x552bfd0` and `0x5611a20`) and the callers of `0x2c1d070`,
  `0x2cf8e00`, `0x58c07d0`, `0x2c78640` and `0x58c06e0` are not followed.
- Next bounded step: decide whether any reader can observe the record between the finalize core's two writer calls
  (`0x46a0288`, `0x46a02b6`): list the panics reachable from the second call before its first store
  (RE-008-node115-link-staking-second-write-exits lists the writer's panic sites) and whether an unwind from there
  releases the lock before the save thread or gossip read `0x4fc2330` runs.
