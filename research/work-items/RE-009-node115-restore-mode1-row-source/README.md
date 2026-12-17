# RE-009: #115 mode-one restore row is an exact-height pick from the marker-admitting checkpoint scan

- Component ID: RE-009 storage and snapshots (issue #3910)
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: origin/main `a29e710832` when checked
- Claim status: observation for the extents, instruction facts, reference inventories,
  segment data flow, templates and tables; inference for the role names (composer,
  materializer, builder, loader, selector, home), which come from the cited packets;
  assumptions and unresolved items are listed below.
- Scope included and excluded: the row that reaches the mode-one restore `0x44681e0` through
  the composer `0x434b9f0`, traced back on every route to the scan that selects it, and the
  directory that scan lists. Excluded: the directory walk and height parse inside the scans
  ([scan errors](../RE-009-node115-checkpoint-scan-errors/README.md)), the parser
  `0x422e410`, the state reader `0x26a3610`, the typed descriptor `0x23b0180`, the restore
  itself, and where the route-a height pointer `r15` and the route-d future fields come from.

## Reproduce

```sh
python3 -B research/work-items/RE-009-node115-restore-mode1-row-source/verify.py
```

Python 3.12.3, Capstone 5.0.7. The script reuses the ELF reader and fact checker of
[restore publication](../RE-009-node115-restore-publication-staging/README.md), checks the
SHA-256 and never runs the binary. A plain run must reproduce [records.json](records.json)
byte for byte; `--write` regenerates it. Runs took 25 to 76 s on a shared machine. The log
is in [validation.txt](validation.txt).

## Evidence

Addresses are virtual. Every extent is an exact FDE. Each instruction fact is checked against
every one-bit change of its bytes, all 8 bits of each byte. Only mutants that the shared checker
of [restore publication](../RE-009-node115-restore-publication-staging/README.md) proves
equivalent may pass, and `slot` and `memcpy` call facts require the near call `ff /2`.

### From the composer back to the builder

| Body (FDE) | Binary-backed behaviour |
| --- | --- |
| composer `0x434b9f0..0x434bd95` | `rdx` is not written before `mov r13, rdx` (`0x434ba40`). The only other write of `r13` in the FDE is the epilogue `pop r13` (`0x434bcec`). `mov rsi, r13`, `mov ecx, 1`, `call 0x44681e0` (`0x434bb47..0x434bb4f`): the mode-one restore receives the composer's `rdx` as its row. |
| materializer `0x3c2e860..0x3c2f45b` | `rdx` is not written from entry to `mov [rsp], rdx` (`0x3c2e8a3`). Up to `mov rdx, [rsp]` (`0x3c2ec0d`) nothing else stores to `[rsp, rsp+8)`. The six calls in between go through `r15` = the `memcpy` GOT slot `0x64df508` (`0x3c2e91d`) and write `rsp+0x260..0x15b0`. `call 0x434b9f0` at `0x3c2ec16` is the composer's only caller; no relocation names the composer. |
| builder `0x3c13610..0x3c136ed` | `mov rdx, rsi` (`0x3c13659`) precedes the only write of `rsi` (`0x3c13662`). The call through slot `0x64e9630` (`0x3c13665`) is the only reference to that slot, which is the only one naming the materializer. |
| builder callers | Slot `0x64e73a0` is the only relocation naming `0x3c13610`. Its only `.text` references are the calls at `0x3c135c2`, `0x2add95b`, `0x2cc19ea` and `0x5646ba2`. No direct call or jump targets the builder. |

So the restore's row is the `rsi` of one of four builder calls.

### Four routes, one kind of selection

| Route | Builder `rsi` |
| --- | --- |
| a: `0x2b41f2d` → loader `0x3c12800` → boundary `0x3c13520` | The caller stores `{0x16929b0(), [r15]}` at `rsp+0x430` (`0x2b41ed7..0x2b41ef9`). Nothing else writes that range before the call: the later `0x16929b0` and `0x2bacad0` calls write `rsp+0x7f0..0x808` and `rsp+0x70..0xa0`. The loader passes that home and `r15 = arg+0x18` (`0x3c12822`) to `0x4468c20` (`0x3c12847`). A `None` panics (`jo` `0x3c12856`, `0x1680c10` at `0x3c129e5`). The four words stay in `r12`, `rbp` and `rsp+0x60` across `0x38dbd80`, which writes `rsp+0x38..0x50`. They are rewritten at the loader's `rsp` and passed as `rdx` (`0x3c128a2`). The boundary keeps that pointer in `rbx` across `0x422e410` and, on its non-1 result (`0x3c1353f`, the only branch to `0x3c13587`), copies the 32 bytes to its own `rsp` and passes `rsp` (`0x3c135b4`). |
| b: `0x2adce40` | Height `r15 = state+0x28` (`0x2add0e5`; `r14` is the reader's `rdx`, `0x2adcef4`, and `0x2adcef9` is the only branch to `0x2add0e5`). The call `0x25d3f20(rsp+0x20, &home, r15)` at `0x2add106` uses `home = 0x16929b0()` at `rsp+0x80`. A non-`i64::MIN` word 0 jumps to `0x2add8e6` (only predecessor `0x2add11d`). The words stay in `r15`, `r12` and `rsp+0x170` across a free, `0x16929b0` (writes `rsp+0x20..0x38`) and `0x2bacad0` (writes `rsp+0x278..0x2a8`). They are rewritten at `rsp+0x20` (`0x2add931..0x2add943`), and `rsi = rsp+0x20`. |
| c: `0x2cc1120` | The same with `r14 = [r15+0x28]` (`0x2cc15ba`), home at `rsp+0x7d0` and `0x25d3f20` at `0x2cc15de`. The words stay in `rbp`, `r14` and `rsp+0x16b0` and are rewritten at `rsp+0x140`. |
| d: `0x2ad9fcc` → `0x56467d0` | The requested height (`rdx`) must equal `state+0x28` (`0x5646a06`, else tag `0x3a`). `0x59ffa30(rsp+0x80, [rsp+0x250], height)` runs at `0x5646a27`; a `None` reaches `0x5646f73`. The row passed is `{len, fresh copy of the selected path bytes, len, selected height}` at `rsp+0x140` (`0x5646b38..0x5646b5a`). The copy comes from `0x6355830` and `memcpy`, or is the dangling pointer 1 for length 0 (`0x5646b33`). `[rsp+0x250]` points at the copy of future `+0x548..+0x578` ([selection exits](../RE-012-node115-startup-join-selection-exits/README.md)). That field is built by `0x2bacad0(future+0x548, &0x16929b0())` at `0x2ad8ec7`, which moves the home triple to `+0` (`0x2bacb61`, `0x2bacb68`) and stores the EvmState entry at `+0x18` (`0x2bacb71`, `0x2bacb7a`). The poll's other `[rbx+0x548]` operands are the path formatter `0x25d3e50` (`0x2ad9e7a`), a load (`0x2ada162`) and cleanup (`0x2adccd2`). |

Each row of this table is checked as linear segments (17 in total, including the
`STATIC_CONFIG` one below). A segment lists every instruction that writes the carried
registers and stack ranges, every branch, and every branch that lands inside it. Where the
row moves through a branch, the segment also checks the predecessor of its start. At each
of the 27 inner calls, no argument register points into a live range. A callee that writes
through `rdi` must stay outside the live ranges (callees without a checked size only above
`rdi`), and carried registers must be callee-saved. Stores are detected conservatively:
Capstone 5.0.7 marks some SSE destinations read-only, so memory operand 0 counts as written
unless the instruction is read-only.

### What the selection scans

| Item | Observation |
| --- | --- |
| Exact selection | `0x4468c20` calls the out-of-line scan `0x4468e30` (`0x4468c51`). It returns `None` on a scan error (`0x4468c76`), otherwise the first row whose word 0 is not `i64::MIN` and whose word 3 equals the height (`0x4468cca`); see [restore input pair](../RE-017-node115-restore-input-pair/README.md). The inlined copies `0x25d3f20` and `0x59ffa30` save the height at `rsp+0xe8` (`0x25d3f31`, `0x59ffa41`) and compare it with word 3 (`0x25d49cf`, `0x5a004df`); see [home selection](../RE-009-node115-checkpoint-home-selection/README.md). |
| Scanned directory | All three scans format `{home}/checkpoint` (`0x434739`), where home is the pointer saved at `[rsp]` (`0x4468e44`, `0x25d3f4a`, `0x59ffa5a`). The three display adapters `0x44dbed0`, `0x25eb3b0` and `0x5a2edc0` all forward to `0x1696d50`. That function prints the string whose pointer and length are at the pointee's `+8` and `+0x10`, so only the first 24 bytes are used. For route d these are the descriptor's home triple. |
| Home | `0x16929b0` reads `STATIC_CONFIG` through GOT `0x64e0918` (→ `0x64f06c0`) and checks its Once word (`+0x50`). It formats `cham_dir` (`+0x18`, printed by `0x1692890`) with `/hyperliquid_data` (`0x44d722`) and then `/evm_db_hub_slow` (`0x43dde9`). Its only stores through the output register are `rbx+0x10` and `rbx` (24 bytes). |
| `0x64f06c0 + 0x18` | The cell's RELATIVE initializer is `0x17785f0`, and its Once word starts at 3 (incomplete). The initializer keeps its output pointer in `r14` (`0x1778600`), calls home_dir `0x17782e0`, then resolve_cham_dir `0x17780c0` with `rdi = rsp` (`0x1778618`). That result stays at `rsp..rsp+0x18` across the metadata, `/code` format and static_config read calls, and is stored at output `+0x18` (`0x17786b4`, `0x17786be`). `0x17780c0` uses `{home}/cham` (`0x44ab69`) or `{home}/hl` (`0x43de29`) when one is a directory, else creates the latter (DirBuilder mode `0o777`, recursive; `0x17781c5..0x17781dd`). This matches the RE-015 reconstruction in [static_config.rs](../../../src/global-constants/src/static_config.rs). |
| Marker admission | All three scans test `{entry}/CHECKPOINT_COMPLETE` (`0x44bb44`) with is_file (slot `0x64e0950` → `0x1500d20`). True frees the string and jumps to the accept block (`0x446932b`, `0x25d4455`, `0x59fff65`). False builds selector 2 through `0x1696b90` (kind names Exchange, Rpc, EvmState; upper-cased by `0x141d8f0`, [marker case](../RE-009-node115-checkpoint-marker-uppercase/README.md)) and tests it. False then rejects (`je` at `0x4469329`, `0x25d4453`, `0x59fff63`); true falls through to the same accept block. |
| Callers | `0x4468e30` has five direct callers, among them mode zero (`0x3915d6d`) and route a (`0x4468c51`). `0x4468c20` has one (`0x3c12847`), `0x25d3f20` two (`0x2add106`, `0x2cc15de`) and `0x59ffa30` one (`0x5646a27`). None of them is named by a relocation. |

### Inferences

- On every route, the mode-one row is a row that the checkpoint scan of
  `{cham_dir}/hyperliquid_data/evm_db_hub_slow/checkpoint` accepted at exactly the requested
  height. Route d hands over a fresh copy with the same path bytes and height.
- The scan does not require the typed marker. A regular `CHECKPOINT_COMPLETE` admits the
  entry on its own; otherwise `CHECKPOINT_COMPLETE_EVMSTATE` must be a regular file. The
  entry is rejected only when neither path passes is_file. Mode zero calls the same
  out-of-line scan, so both modes choose from rows admitted by one rule. What the restore
  does with the markers afterwards is covered by the
  [admission](../RE-009-node115-restore-mode1-admission/README.md) and
  [publication](../RE-009-node115-restore-publication-staging/README.md) packets.
- The open item "how the base field at `0x64f06c0 + 0x18` is set" is `STATIC_CONFIG.cham_dir`,
  which is already reconstructed in `src/global-constants`.

### Assumptions

Callees write the caller's frame only through `rdi`, and only at or above it. Checked
output sizes: `memcpy` (`edx`), `0x16929b0` 24 bytes and `0x2bacad0` 48 bytes (all their
stores through the output register are listed), and `0x38dbd80` 24 bytes (it hands its output
to the String formatter). Calls return. Exception edges are excluded.

### Unresolved

- What route a's `r15` points to (see
  [startup end height](../RE-012-node115-startup-end-height/README.md)).
- Which poll states connect `0x2ad8ec7` with `0x2ad9fcc` (only direct `[rbx+0x548]`
  operands were inventoried).
- What `0x422e410` returns beside its tag.

## Implementation and comparison

No Rust change. `DbHome::find_checkpoint_at` in
[db_home.rs](../../../src/node115-db/src/db_home.rs) already selects an exact height over the
discovery scan of `{home}/checkpoint`. That scan (`scan_markers` in
[node115-checkpoint-discovery](../../../src/node115-checkpoint-discovery/src/lib.rs)) admits
an entry when `CHECKPOINT_COMPLETE` or `CHECKPOINT_COMPLETE_EVMSTATE` is a regular file, as
the three binary scans do. No byte comparison is claimed.

## Results and limitations

- verify.py: 26/26 FDE extents and 279/279 instruction facts. The 1,405 fact bytes give
  11,240 one-bit mutants: 11,077 rejected and 163 equivalent (REX.B with a RIP-relative
  operand 24, REX.X without a SIB byte 119, REX.R without a register 11, REX.W on a
  fixed-size operation 9). The run also covers the reference inventories, 17 segments with 27
  inner calls, 3 scans, and the templates, kind tables and `STATIC_CONFIG` cell. A
  records.json with one changed address fails.
- Review correction (2026-12-17, from the review of the sidecar packet `41d3a7adec`): the
  earlier count (1,381 rejected, 24 REX.B) flipped only bit 0 of each byte. With all 8 bits,
  26 far calls (`ff15` → `ff1d`) passed the old `slot` and `memcpy` predicates, the first at
  `0x1696c34`, the `memcpy` call at `0x5646a97`. They are now rejected. No fact or other record
  changed.
- No progress gate is requested. This answers which scan selects the mode-one row and
  whether it needs the typed marker. It does not establish byte identity of any function.
