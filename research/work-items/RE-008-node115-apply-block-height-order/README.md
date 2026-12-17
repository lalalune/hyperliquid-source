# RE-008: when does node #115 advance block height and consensus_time, relative to the staking action?

- Component ID: `staking` (issue #3928). This answers the open item left by
  [RE-008-node115-panic-window-readers](../RE-008-node115-panic-window-readers/README.md) and
  [RE-008-node115-panic-exit-paths](../RE-008-node115-panic-exit-paths/README.md): whether the block that panics in the
  link-staking writer has already advanced the engine record's `height` (`+0x28`) or `consensus_time` (`+0x60..+0x6c`)
  before the panic, which decides whether the `visor_abci_state.json` written during the exit window reports a block
  that never completed.
- Target: node #115 `artifacts/node/115/hl-node`, 105,896,032 bytes, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The imported `Image` checks size and digest.
- Claim status: instruction bytes, FDE extents, LSDA call-site rows, dominance and reaching definitions on the FDE CFG,
  the register-flow store census and the interpreted vectors are observations. "engine", "record", "slot", "begin
  step", "action dispatch", "output buffer", "dispatch result", "Vec", "staging buffer" and "`Option::take`" are
  inferred labels. "height" and "consensus_time" for record `+0x28` and `+0x60` follow
  [RE-012-node115-visor-state-read](../RE-012-node115-visor-state-read/README.md) and
  [RE-008-height-advance-115](../RE-008-height-advance-115/README.md). The binary was not executed.
- Reused code: `Image` (ELF, FDE, LSDA and relocation views), `REG64` and `PIN` are imported from
  [RE-008-node115-link-staking-second-write-exits/verify.py](../RE-008-node115-link-staking-second-write-exits/verify.py).
  `Machine` and `decode` come from the shared interpreter `tools/x86_115.py`.
- Builds on: [RE-008-height-advance-115](../RE-008-height-advance-115/README.md) first mapped the begin step's
  saturating height store and the order begin call `0x5a04fe9` < dispatch call `0x5a055b0` < height read `0x5a055e6`.
  This packet proves that order on the FDE CFG, resolves the begin step's stores to the live record through the
  register flow, interprets them, and draws the consequence for the panic window. The link-staking packet maps the
  unwind chain from the writer `0x3ce1080` through `0x54897e0` and `0x5a04e40`.
- Corrections after the review of the first version (`40ef47fa6e`):
  - findings 3 and 6 (commit `3a5a60413d`): the store block at `0x59ecd2d` writes a stack buffer, not the engine
    (section 4);
  - findings 2 and 5 (commit `e95213d714`): apply's output words `+0x28` and `+0x60` are `Vec` fields, not the new
    height and consensus_time (section 3);
  - findings 1 and 4 (commit `cbf2ba856c`): the first answer ("No") is reversed. The begin step writes the live
    record in place before the dispatch;
  - finding 7 (this commit): the first version's order check compared a constant list with itself, and every control
    hit a witness row, so no semantic check was shown to matter. Now the order claims are dominance results on the FDE
    CFG, the semantic checks run before the witness rows, each control must be rejected by the one check it targets,
    `verify.py` fails if any named check has no such control, and `mutants.py` removes each check from the source and
    requires the verifier to fail.

## Answer

Yes. Before the action dispatch that reaches the staking writer, the apply body calls the begin step `0x5483850` with
`&engine.record_slot`, and the begin step advances the live record in place. It writes `height + 1` (saturating at
`u64::MAX`) to `+0x28`, and, when the block time is strictly later than the stored one, the new 12-byte time to
`+0x60` (keeping the previous one at `+0x6c`). The record is `[engine+0x450] = [runner+0xb00]`. When the staking writer
panics, that record therefore already holds the panicking block's height and, if it was later, its time. The save
thread reads exactly these words (`0x4fc48aa`: `[r14+0xb00]`, then `+0x28` at `0x4fc48bd`, `+0x68` at `0x4fc48d2`, `+0x60`
at `0x4fc48d9`), so each `visor_abci_state.json` written in the exit window reports a block that never completed.

### 1. The begin step runs before the dispatch, on the live record

In the apply body `0x5a04e40` (`apply(out, engine, block)`, `r12 = engine` at `0x5a04e54`):

- the begin call `0x5a04fe9` gets `rsi = lea [r12+0x450]` (`0x5a04fde`), and the dispatch call `0x5a055b0` gets
  `rsi = [rsp+0xe8]`, spilled from `lea rax,[r12+0x450]` (`0x5a04f5f`, `0x5a04f67`, `0x5a055a8`). The register flow
  resolves `rsi` at both calls to `engine+0x450`, the record slot.
- on the FDE CFG with call -> landing-pad edges, `0x5a04fe9` dominates `0x5a055b0` and is not on a cycle: every path to
  the dispatch runs the begin step exactly once first.

In the begin step `0x5483850`, `r13 = [rsi]` (`0x5483867`) is the record and `r12 = r13 + 0x60` (`0x548386f`). The register
flow resolves these stores to record words `+0x28..+0x78`:

| Store | Record word | Width | Value |
| --- | --- | --- | --- |
| `0x54838b7` | `+0x74` | 4 | previous time, last word (only when the new time is later) |
| `0x54838bf` | `+0x6c` | 8 | previous time, first two words (same condition) |
| `0x54838c6` | `+0x60` | 8 | new time, first two words (same condition) |
| `0x54838ce` | `+0x68` | 4 | new time, last word (same condition) |
| `0x54838e5` | `+0x28` | 8 | `height + 1`, or `u64::MAX` when `height + 1` overflows |
| `0x54838f1` | `+0x30` | 8 | the round argument (`rcx`) |

The begin step also writes record words `+0x0`, `+0x8`, `+0xe08`, `+0xf28` and `+0x41a0`. The height store lies on every
path from the begin step's entry to each of its returns, is not on a cycle, and no call runs before it. So once the
begin call returns, the record's height has advanced by exactly one (saturating).

The interpreter (`tools/x86_115.py`) runs the begin step from its entry to `0x5483903` (no call on that range) against a
synthetic record. The time is compared as `(i32, u32, u32)`, the first word signed and the other two unsigned:

| Case | Height before -> after | Stored time -> after | Time moved |
| --- | --- | --- | --- |
| `later_secs` | 41 -> 42 | `(0xfd0020, 3600, 500)` -> `(0xfd0020, 3601, 0)` | yes, old value at `+0x6c` |
| `later_frac` | 41 -> 42 | -> `(0xfd0020, 3600, 501)` | yes |
| `later_date` | 41 -> 42 | -> `(0xfd0030, 0, 0)` | yes |
| `equal` | 41 -> 42 | unchanged | no, `+0x6c` untouched |
| `earlier_secs`, `earlier_frac` | 41 -> 42 | unchanged | no |
| `date_signed_new_negative` | 41 -> 42 | `(0x10, 0, 0)`; new `(-0x10, 5, 5)` is earlier | no |
| `date_signed_old_negative` | 41 -> 42 | `(-0x10, 5, 5)` -> `(0x10, 0, 0)` | yes |
| `secs_unsigned`, `frac_unsigned` | 41 -> 42 | `0x7fffffff` -> `0x80000000` is later | yes |
| `height_max_minus_1` | `2^64-2` -> `2^64-1` | moved | yes |
| `height_saturates` | `2^64-1` -> `2^64-1` | moved | yes |

In every case the changed 8-byte record words are `+0x0`, `+0x28` (except on saturation), `+0x30`, `+0xe08` and
`+0xf28`, plus, when the time moves, those words of `+0x60..+0x78` whose bytes differ.

### 2. What else touches the record before the panic

The checks below bound what could undo the begin step's writes between its return and the panic. They do not follow
every callee.

- Apply stores nothing into the record or its slot: no store anywhere in `0x5a04e40` (landing pads included) resolves
  to the record or to `engine+0x450..+0x458`. 15 stores have a base the flow does not resolve.
- Apply calls that can run before the dispatch and get the engine, the slot or the record in an argument register:
  `0x5a04e64` -> `0x5c842e0` (the clock read; `rsi` still holds the engine argument), `0x5a04fe9` -> the begin step,
  and `0x5a052ed` -> `0x5486610` with the slot. `0x5486610` stores nothing through the slot. It passes the slot on inside
  two stack structures: `[rsp+0x20]` (slot at `+0x18`, `0x5486659`) to `0x564b5f0` (`0x548666b`), and `[rsp+0x40]` (slot
  at `+0x20`, `0x54866ac`) to `0x5961480` (`0x54866be`). Those two callees are not followed here.
- The dispatch `0x54897e0` loads the record from the slot (`r12 = [rsi]` at `0x54897fb`), and `r12` is still the record
  at the chain edge `0x5489ea6` toward the writer. The dispatch body writes record words in place at 10 sites (`+0x0`,
  `+0x610..+0x630`, `+0x9f8..+0xa18`, `+0x3378`, `+0x3728`), but none of `+0x28..+0x30`, `+0x60..+0x78` or the slot.
  16 of its stores have a base the flow does not resolve.
- The dispatch call's LSDA row in apply is a cleanup row (landing pad `0x5a063db`), so apply does not catch a panic from
  it. [RE-008-node115-panic-exit-paths](../RE-008-node115-panic-exit-paths/README.md) shows that no frame up to the
  thread root catches either.
- No store in `0x4fcac10`, `0x59ec200`, `0x5443930`, `0x56185e0`, `0x5a04e40`, `0x5483850` or `0x54897e0` goes through a
  `+0x450` or `+0xb00` displacement from a non-stack base, so nothing on this path swaps the record slot.
- Consistency (inference): after the dispatch, apply re-reads `[record+0x28]` (`0x5a055de`, `0x5a055e6`) and compares it
  with its counter (RE-008-height-advance-115). That read expects the value the begin step wrote.

### 3. Apply's output words `+0x18..+0x30` and `+0x60..+0x78` are `Vec` fields

The apply body saves `out` at `[rsp+0x1b0]` (`0x5a04e57`) and reloads it into `rax` at `0x5a06001`. On the FDE CFG that
load is the only definition of `rax` reaching the stores below, and the register flow resolves `rax` there to `out`.

| Output words | Copied from | What it is |
| --- | --- | --- |
| `out+0x18..+0x30` (`0x5a06034`, `0x5a06028`) | `[rsp+0x260..+0x278]`, the 24-byte value that `0x5b785d0` builds through its `rdi` (call `0x5a05591`) | `Vec{cap, ptr, len}` of `0x38`-byte elements. The empty form `0x5b785d0` writes is `{0, 8, 0}` (`0x5b786cb`, `0x5b786d2`, `0x5b786df`, through `r15 = rdi`), and the serial wrapper frees `cap * 0x38` bytes at `ptr = out+0x20` (`0x59ed077..0x59ed092`). `out+0x28` is its length. |
| `out+0x30..+0x78` (`0x5a06058..0x5a06070`) | bytes `0..0x48` of the dispatch result `[rsp+0x160]` (dispatch call `0x5a055b0`, `rdi = rsp+0x160`) | `out+0x60..+0x78` is result `+0x30..+0x48`, a `Vec{cap, ptr, len}` of `0x68`-byte elements. Apply walks `ptr = +0x38` over `len = +0x40` elements with stride `0x68` (`0x5a058d0..0x5a05906`, unrolled four times: loads at `+0`, `+0x68`, `+0xd0`, `+0x138`, step `0x1a0`). The serial wrapper walks `out+0x68` over `out+0x70` elements of `0x68` bytes and frees `cap = out+0x60` times `0x68` (`0x59ed0f8..0x59ed13d`). |

The stack offsets are taken from the register flow's tracked `rsp`: the serial wrapper's output buffer is `[rsp+0x2c0]`
(`0x59ec29b`), and its drop offsets above are relative to that base. The layout-A step `0x5a07ec0` stores to its first
argument `+0x60` at `0x5a083ee` and `0x5a08506`; each is a 16-byte copy of `[rsp+0x108]` inside a larger stack block copy,
through `rbx` (only reaching definition `mov rbx, rdi` at `0x5a07ed4`). None of these words is the height or the time.

### 4. The serial wrapper's store block writes a stack buffer, not the engine

The serial wrapper `0x59ec200` (the one the write wrapper `0x4fcac10` calls) takes `engine = [rcx+0x50]` (`0x59ec27f`),
calls apply into a local stack buffer (`lea rdi,[rsp+0x2c0]` at `0x59ec29b`, `call 0x56185e0` at `0x59ec2a8`, which
forwards to `0x5a04e40` at `0x5618630`), then reads the live record (`rax = [r13+0x450]` at `0x59ec2b4`,
`rbx = [rax+0x28]` at `0x59ec2bb`). The rayon job closure `0x5443930` also calls apply through `0x56185e0` (`0x54439ad`).

The store block `0x59ecd28..0x59ecd72` is not an engine write:

- the only definition of `rbp` that reaches `0x59ecd2d` on the FDE CFG (with landing-pad edges) is
  `lea rbp, [rsp+0x48]` at `0x59ecc67`; no path from the entry reaches the block without it. The register flow
  resolves every store base in the block to the stack. So the destination is a stack buffer.
- the source is `r12 = r13 + 8` (`0x59ecc63`), with `r13 = [rsp+0xc0]` (`0x59ecc4d`) and `[rsp+0xc0] = [env+0x30]`
  (`0x59ec24f`, `0x59ec253`), where `env` is the wrapper's `rcx` argument. The block copies `0x78` bytes.
- then `0x59ecd83` stores `0x8000000000000000` through `rcx = r13` (`0x59ecd76`), the old `[env+0x30]` pointer.
  Inference: an `Option::take` of a value behind `[env+0x30]` (niche `0x8000000000000000`) into a stack local.
  [RE-017-abci-post-root-115](../RE-017-abci-post-root-115/README.md) binds the same instructions as its bridge
  staging base (`0x59ecc67`) and staging tail (`0x59ecd2d`).

## Reproduce

From the repository root (Python 3.12.3, Capstone 5.0.7):

```
python3 research/work-items/RE-008-node115-apply-block-height-order/verify.py
python3 research/work-items/RE-008-node115-apply-block-height-order/mutants.py   # optional, about 2.5 min
```

`verify.py` recomputes every fact, compares the result with [records.json](records.json) and runs the controls. Run
time is under 10 s; peak RSS is under 1 GB. `--write` regenerates `records.json`. `mutants.py` deletes one check at a
time from a copy of `verify.py` and requires each copy to fail. [offline.log](offline.log) records both runs. The binary
is never executed; the begin step is interpreted, not run.

## Controls

The named checks run first and the witness rows last. Each control mutates target bytes in memory (the parsed FDE
table is reused; the interpreter gets the same bytes as patches) and must be rejected by the check named here, which
`records.json` records. `verify.py` also fails if a named check has no control.

| Control | Rejected by |
| --- | --- |
| `movzx` at `0x5a04fca` turned into `je 0x5a04fee` (a path around the begin call) | `begin_dominates_dispatch` |
| begin call `0x5a04fe9` NOPed | `begin_dominates_dispatch` |
| height store `0x54838e5` NOPed | `begin_record_stores` |
| time store `0x54838c6` NOPed | `begin_record_stores` |
| `mov rsi,[r13+0x28]` at `0x54838d3` turned into `je 0x54838e9` (a path around the height store) | `begin_height_every_return` |
| `cmovne rdx, rsi` at `0x54838e1` turned into `mov rdx, rsi` (no saturation) | `begin_emulation` |
| apply's height read `0x5a04ed7` turned into a store `mov [rcx+0x28], r8` through the record | `apply_record_stores` |
| `mov [r12+0x28], r12` planted at `0x54897fe` in the dispatch (a store in a callee) | `dispatch_record_stores` |
| `mov r12,[rsi]` at `0x54897fb` turned into `mov r12, rsi` (the dispatch keeps the slot, not the record) | `record_slot_args` |
| dispatch call's LSDA row pointed at action 1, and action 1's filter `-1` made `+1` (a catch row) | `dispatch_row_not_catch` |
| serial wrapper's `mov rax,[r13+0x450]` at `0x59ec2b4` turned into a store to the slot | `slot_never_stored` |
| `mov [rsp+0x38], r14` at `0x5486659` stores `rsi` instead (the slot no longer reaches `0x564b5f0`) | `slot_callee_0x5486610` |
| `mov [r14], r15` planted at `0x5486630` (a store through the slot in `0x5486610`) | `slot_callee_0x5486610` |
| `mov rcx,[rsp+0x258]` at `0x5a06009` turned into `mov rax,[rsp+0x258]` | `output_pointer_defs` |
| a second `mov rax,[rsp+0x1b0]` at `0x5a06009` | `output_pointer_defs` |
| output pointer reloaded from `[rsp+0x1b8]` at `0x5a06001` | `output_pointer_flow` |
| empty `Vec` pointer `8` -> `0x10` at `0x5b786d2` | `output_words` |
| serial drop element size `0x38` -> `0x30` at `0x59ed08c` | `witness` |
| staging base `lea rbp,[rsp+0x48]` NOPed at `0x59ecc67` | `serial_staging_defs` |
| `mov rbp, rax` planted at `0x59ecd1e` in the staging loop | `serial_staging_defs` |
| a second `lea rbp,[rsp+0x48]` at the loop head `0x59ecc90` | `serial_staging_defs` |
| staging base `lea rbp,[r13+0x48]` at `0x59ecc67` | `serial_staging_base` |
| save-thread height read `+0x28` -> `+0x20` at `0x4fc48bd` | `witness` |
| one ELF byte flipped | SHA-256 |

## Limitations and next step

- The store census resolves bases through registers and spilled stack words only. Stores whose base it cannot resolve
  (15 in apply, 4 in the begin step, 16 in the dispatch) could alias the record. Stack words are assumed not to be
  rewritten by callees; whether their addresses escape is not checked.
- Callees are not followed: the begin step's later calls (including the slot call at `0x5483e4a` that gets
  `record+0x40c0`), `0x564b5f0` and `0x5961480` (which get the slot inside a structure), and the dispatch's callees,
  including the writer chain. Any of them could write `+0x28` or `+0x60` again. None is known to, and apply's own
  height read after the dispatch expects the begin step's value.
- The meaning of record words `+0x0`, `+0x8`, `+0xe08`, `+0xf28` and `+0x41a0` (begin step) and of the words the
  dispatch writes is not established. `+0x30` is the round per RE-008-height-advance-115.
- Next bounded step: the record is mutated in place by both the begin step and the dispatch, so the whole-state
  snapshot read `0x4fc2330` (RE-008-node115-panic-window-readers) can serialize a half-applied block. Establish whether
  the link-staking map (exchange `+0x40a0`, [RE-010-node115-link-staking-wrapper](../RE-010-node115-link-staking-wrapper/README.md))
  lies inside this record, and whether the writer chain from `0x5489ea6` updates it in place.
