# RE-008: is node #115's link-staking map part of the live engine record, and does the writer chain update it in place?

- Component ID: `staking` (issue #3928). This answers the next step left by
  [RE-008-node115-apply-block-height-order](../RE-008-node115-apply-block-height-order/README.md): the begin step and
  the dispatch mutate the record `[engine+0x450]` in place, so does the link-staking map (`exchange +0x40a0` in
  [RE-010-node115-link-staking-wrapper](../RE-010-node115-link-staking-wrapper/README.md)) lie inside that record, and
  does the writer chain from the dispatch edge `0x5489ea6` update it in place?
- Target: node #115 `artifacts/node/115/hl-node`, 105,896,032 bytes, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The imported `Image` checks size and digest.
- Claim status: instruction bytes, FDE extents, LSDA call-site rows, jump tables, `R_X86_64_RELATIVE` relocations,
  the register-flow values at call sites, CFG reachability and string bytes are observations. "engine", "record",
  "dispatch", "router", "handler", "prerequisite", "finalize core", "request core", "writer" and "map" are labels
  taken from the packets cited here. The binary was not executed.
- Reused code: `CFG`, `Flow` (register flow; `REC` = the record `[engine+0x450]` points to), `reaching_defs`,
  `require` and `Image` are imported from
  [RE-008-node115-apply-block-height-order/verify.py](../RE-008-node115-apply-block-height-order/verify.py), which
  imports `Image` from [RE-008-node115-link-staking-second-write-exits/verify.py](../RE-008-node115-link-staking-second-write-exits/verify.py).
  This packet adds jump-table edges (`TCFG`), a frame-by-frame flow along the chain, a pointer-to-record value for the
  encoder (`PFlow`) and the checks below.

## Answer

Yes to both. The map is the 32-byte value at record `+0x40a0..+0x40c0`, the same object the whole-state encoder
serializes as `staking_link_tracker`. Every frame from the dispatch edge to the writer passes the live record pointer,
not a copy, and the writer stores the map value through it.

### 1. The chain passes the live record pointer (checks `chain_targets`, `edge_args`, `map_offset`)

The flow starts in the dispatch `0x54897e0` with `rsi = &engine.record_slot` (as apply calls it). The dispatch loads
the record (`r12 = [rsi]`, `0x54897fb`). Each later frame starts with the value its incoming edge passes. At every
edge the argument register holds a record pointer on all paths:

| Edge (frame -> callee) | Argument at the call |
| --- | --- |
| `0x54897e0` -> `0x5605ee0` at `0x5489ea6` (and `0x548a3ad`) | `rsi = [rsp+8]` = record |
| `0x5605ee0` -> router `0x54a3a00` at `0x56092d9` | `rsi` = record |
| router -> handler `0x54f56c0` at `0x54a3dbc` | `rsi = r13` = record (93 router calls get the record in an argument register) |
| handler -> slot `0x64e7a80` (RELATIVE `0x469fe90`, finalize core) at `0x54f5d28` | `rsi = r15` = record `+0x40a0` (`add r15, 0x40a0` at `0x54f5ceb`) |
| handler -> prerequisite `0x5611bd0` at `0x54f5eff` | `rsi = r15` = record |
| prerequisite -> slot `0x64e7f20` (RELATIVE `0x469fa60`, request core) at `0x5611d3c` | `rsi` = record `+0x40a0` (`add rsi, 0x40a0` at `0x5611d32`) |
| finalize core -> writer `0x3ce1080` at `0x46a0288` and `0x46a02b6` | `rsi = r13` = record `+0x40a0` |
| request core -> writer at `0x469fe49` | `rsi = r13` = record `+0x40a0` |

`0x5605ee0` dispatches through four tables (`0x927e24`, `0x927e38`, `0x927e4c` twice, 5 entries each) and the router
through one (`0x92688c`, 92 entries); their targets are CFG edges.

### 2. The handler splits the two modes on payload byte `+0x3d` (check `mode_split`)

In `0x54f56c0`, `cmp byte ptr [rcx + 0x3d], 0` (`0x54f5ce1`) falls into `je 0x54f5ec9` (`0x54f5ce5`). On the FDE CFG the
finalize call `0x54f5d28` is unreachable without the not-taken edge (byte nonzero), and the prerequisite call `0x54f5eff`
is unreachable without the taken edge (byte zero). This matches the mode split of
[RE-010-link-staking-state-115](../RE-010-link-staking-state-115/README.md). The prerequisite reads record `+0xfb0`,
`+0xfb8` and `+0xfc0` and passes record `+0xfb0` to the compact lookup `0x4556850` (`0x5611cd3`) before the request core.

### 3. The writer stores the map value through that pointer (check `writer_header_stores`)

With `rsi = record + 0x40a0`, every store in `0x3ce1080` whose base the flow resolves to the record lands inside
`+0x40a0..+0x40c0`, and together they cover all 32 bytes:

| Path | Stores (site: record offset, width) |
| --- | --- |
| normal | `0x3ce10cf`: `+0x40a8`, 8; `0x3ce10d8`: `+0x40b8`, 8; `0x3ce11d6`: `+0x40a0`, 8; `0x3ce11da`: `+0x40a8`, 8; `0x3ce11df`: `+0x40b0`, 8; `0x3ce11e8`: `+0x40b8`, 8; `0x3ce123e`: `+0x40a0`, 8; `0x3ce124b`: `+0x40a8`, 8; `0x3ce1257`: `+0x40b0`, 16; `0x3ce13b3`: `+0x40a0`, 8; `0x3ce13bf`: `+0x40b8`, 8; `0x3ce13cb`: `+0x40a8`, 16 |
| only after the landing pad of the call `0x3ce11c6` (pad `0x3ce158e`) | `0x3ce158e`: `+0x40a0`, 8; `0x3ce1592`: `+0x40a8`, 8; `0x3ce1597`: `+0x40b0`, 8; `0x3ce15a0`: `+0x40b8`, 8 |

The writer also passes the same pointer to `0x4559130` (`0x3ce1208`) and `0x4546140` (`0x3ce1317`). In the finalize and
request cores no store whose base the flow resolves goes to the record; they reach the map through the writer.

### 4. The whole-state encoder serializes the same offset (check `snapshot_field`)

`0x4e4b860`, the last frame of the snapshot path that
[RE-008-node115-panic-window-readers](../RE-008-node115-panic-window-readers/README.md) follows from `state = [ctx+0x450]`,
stores its state argument at `[rsp+0xc8]` (`0x4e4b892`) and calls the encoder `0x5480950` with `rsi = rsp+0xc8`
(`0x4e4b8de`). The encoder loads that word (`mov r15, [r15]`, `0x54809c1`) and calls the field encoder `0x5675030` with
`rdx = record + 0x40a0` (`0x54813c6`). The field encoder passes the 20-byte key at `0x929880`, `staking_link_tracker`,
to `0x57cf860` (`0x5675053`) and tail-calls `0x5363e30` with `rsi = record + 0x40a0` (`0x567506c`). This agrees with row 57
of [RE-009-state-encoder-layout-115](../RE-009-state-encoder-layout-115/README.md) (`exchange.staking_link_tracker`,
`lea rdx, [r15 + 0x40a0]`), now tied to the record the writer chain holds.

### Consequence (inference)

The finalize core's two writer calls (trading row -> `(1, staking)`, then staking row -> `(2, trading)`,
RE-010-link-staking-state-115) change `exchange.staking_link_tracker` inside the live record, after the begin step has
advanced that record's height and time (apply-order packet). A reader that serializes the record after the first write
and before the second would see a half-finalized link. Whether any reader can run in that interval (the writer holds the
exclusive lock; allocation failure aborts, RE-008-node115-link-staking-second-write-exits) is not established here.

## Reproduce

From the repository root (Python 3.12.3, Capstone 5.0.7):

```
python3 research/work-items/RE-008-node115-link-staking-map-in-record/verify.py
```

It recomputes every fact, compares the result with [records.json](records.json) and runs the controls. Run time is
about 7 s; peak RSS is about 1.9 GB. `--write` regenerates `records.json`. [offline.log](offline.log) records the run.

## Controls

Each control mutates bytes in memory and must be rejected by the check named here, which `records.json` records.
`verify.py` also fails if a named check has no control.

| Control | Rejected by |
| --- | --- |
| router call `0x54a3dbc` retargeted to `0x54f5f60` | `chain_targets` |
| addend of the `0x64e7a80` relocation set to `0x469fa60` | `chain_targets` |
| first entry of the router table `0x92688c` set to 0 (leaves the FDE) | `jump_tables` |
| dispatch edge reload `mov rsi, [rsp+8]` at `0x5489e9f` turned into `[rsp+0x10]` | `edge_args` |
| `mov rsi, r15` at `0x54f5d25` turned into `mov rsi, r14` | `edge_args` |
| `add r15, 0x40a0` at `0x54f5ceb` turned into `0x40a8` | `map_offset` |
| `add rsi, 0x40a0` at `0x5611d32` turned into `0x40a8` | `map_offset` |
| mode byte `+0x3d` at `0x54f5ce1` turned into `+0x3e` | `mode_split` |
| `je` at `0x54f5ce5` turned into `jne` | `mode_split` |
| writer store `0x3ce15a0` moved to `+0x20` (past the value) | `writer_header_stores` |
| writer store `0x3ce10cf` moved to `-0x8` (below the value) | `writer_header_stores` |
| `lea rsi, [rsp+0xc8]` at `0x4e4b8d3` turned into `[rsp+0xc0]` (the height copy) | `snapshot_field` |
| encoder field address `lea rdx, [r15+0x40a0]` at `0x54813b9` turned into `0x40a8` | `snapshot_field` |
| key length `0x14` at `0x5675048` turned into `0x13` | `snapshot_field` |
| one ELF byte flipped | SHA-256 |

## Limitations and next step

- The register flow follows `mov`, `lea`, `add`/`sub` of immediates and spilled stack words. It assumes callees keep
  callee-saved registers and do not rewrite the caller's stack words (the dispatch edge reloads the record from
  `[rsp+8]`; the encoder input is a stack word of `0x4e4b860`). Stores whose base it does not resolve could alias the
  record: dispatch 16, `0x5605ee0` 29, router 8, handler 26, prerequisite 6, finalize core 15, request core 18, writer 8.
- Jump tables are read from index 0 until an entry leaves the FDE or reaches the next table of the function; the
  bounds checks are not used. Extra entries can only add paths, which can only remove register facts.
- The binding of `0x4e4b860`'s argument to the record rests on RE-008-node115-panic-window-readers; it is not re-derived here.
- Writes into the map's heap storage are not record words, and the writer's callees (`0x4546140`, `0x4559130`,
  `0x3dc74f0`, `0x3909130` and the tree insertion) are not followed. What the landing-pad stores restore is read from
  the disassembly only (they store the same registers `r15`, `r14`, 0, `rbx` as `0x3ce11d6..0x3ce11e8`).
- The other link-staking wrappers (`0x2c1d070`, `0x58c07d0` and their callers) are not covered.
- Next bounded step: decide whether any reader can observe the record between the finalize core's two writer calls
  (`0x46a0288`, `0x46a02b6`): list the panics reachable from the second call before its first store
  (RE-008-node115-link-staking-second-write-exits lists the writer's panic sites) and whether an unwind from there
  releases the lock before the save thread or gossip read `0x4fc2330` runs.
