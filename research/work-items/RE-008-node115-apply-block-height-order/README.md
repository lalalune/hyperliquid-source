# RE-008: when does node #115 advance block height and consensus_time, relative to the staking action?

- Component ID: `staking` (issue #3928). This answers the open item left by
  [RE-008-node115-panic-window-readers](../RE-008-node115-panic-window-readers/README.md) and
  [RE-008-node115-panic-exit-paths](../RE-008-node115-panic-exit-paths/README.md): whether the block that panics in the
  link-staking writer has already advanced the engine record's `height` (`+0x28`) or `consensus_time` (`+0x60/+0x68`)
  before the panic, which decides whether the `visor_abci_state.json` written during the exit window reports a block
  that never completed.
- Target: node #115 `artifacts/node/115/hl-node`, 105,896,032 bytes, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The imported `Image` checks size and digest.
- Claim status: instruction bytes, FDE extents, call targets, LSDA call-site rows and the store census are observations.
  "engine", "live record", "state record", "output buffer", "block height", "consensus_time", "action dispatch",
  "staking writer", "layout-A step" and "in-place install" are inferred labels, consistent with
  [RE-012-node115-visor-state-read](../RE-012-node115-visor-state-read/README.md),
  [RE-017-state-snapshot-handoff-115](../RE-017-state-snapshot-handoff-115/README.md) and
  [RE-008-slow-abci-apply-block-115](../RE-008-slow-abci-apply-block-115/README.md). The binary was not executed.
- Reused code: `Image`, `fde_at`, `row_class`, `control_target` and `PIN`/`SIZE` are imported from
  [RE-008-node115-link-staking-second-write-exits/verify.py](../RE-008-node115-link-staking-second-write-exits/verify.py).
- Builds on: that packet maps the staking writer `0x3ce1080` and the no-catch unwind chain
  `writer -> finalize 0x469fe90 -> ... -> 0x54f56c0 -> 0x54a3a00 -> 0x5605ee0 -> 0x54897e0 -> 0x5a04e40` out to the
  rayon/driver roots. This packet does not re-derive that chain; it adds the ordering and the store destinations.

## Answer

No. On this path the applying block's new `height` and `consensus_time` are produced only into a transient output
buffer, only **after** the action dispatch that reaches the staking writer, and they are never written to the live
engine record `[runner+0xb00]` inside block apply. So when the staking writer panics, the live record still carries the
previous (last-committed) block's `height` and `consensus_time`, and the save thread's fixed-field reads (mapped by
RE-008-node115-panic-window-readers) report the last completed block, not the panicking one.

### 1. The apply body reads the live record and writes a fresh output buffer

The block-apply body is `0x5a04e40` (FDE `0x5a04e40..0x5a065f8`). It is called as `apply(out_ptr, engine, &block)`:

- `r12 = engine` (`0x5a04e54`); the output pointer is saved at `[rsp+0x1b0]` (`0x5a04e57`).
- it **reads** the live record through the engine: `rcx = [r12+0x450]` (`0x5a04ebb`), then `r8 = [rcx+0x28]`
  (`0x5a04ed7`). `[r12+0x450]` is the record pointer `[runner+0xb00]` (RE-012 / RE-017); `+0x28` is `height`.

The new block's fields are stored to the output buffer, not to the live record. `rax = [rsp+0x1b0]` (the output pointer,
`0x5a06001`) and:

| Store | Field | Destination |
| --- | --- | --- |
| `0x5a06028` `mov [rax+0x28], rcx` | `height` | output buffer `+0x28` |
| `0x5a06064` `movups [rax+0x60], xmm3` | `consensus_time` (`+0x60/+0x68`) | output buffer `+0x60` |

`rax` is not rewritten between `0x5a06001` and `0x5a06064`. A census of every mov-family store in `0x5a04e40` whose
destination is `[base+disp]` with `base` a general register other than `rsp` and `disp` in `{0x28, 0x60, 0x68}` returns
exactly these two rows, both with `base = rax`. There is no store to those offsets through the live-record base, so apply
does not mutate `height` or `consensus_time` of `[runner+0xb00]` in place.

The layout-A step `0x5a07ec0`, called from apply at `0x5a05fc9`, behaves the same: `rbx = rdi` (its own output pointer,
`0x5a07ed4`); it reads the live record (`rsi = [rsi+0x450]` at `0x5a07ed7`, `r15 = [rsi+0x28]` at `0x5a07ede`) and writes
`consensus_time` only to `[rbx+0x60]` (`0x5a083ee` and `0x5a08506`, the two mode branches).

### 2. The action dispatch runs before the height / consensus_time stores

Inside `0x5a04e40` the four relevant sites are in strictly increasing address (= linear) order:

| Address | Role |
| --- | --- |
| `0x5a055b0` | `call 0x54897e0` — action dispatch; first edge of the staking-writer chain |
| `0x5a05fc9` | `call 0x5a07ec0` — layout-A step |
| `0x5a06028` | store new `height` to the output buffer |
| `0x5a06064` | store new `consensus_time` to the output buffer |

`0x54897e0` is called with `rsi = &engine.record_slot` (`lea rax,[r12+0x450]` at `0x5a04f5f`, saved at `0x5a04f67`,
reloaded into `rsi` at `0x5a055a8`) and `rdi = [rsp+0x160]`, a separate output buffer. Inside, `r12 = [rsi]` (`0x54897fb`)
is the live record, and the output buffer is saved at `[rsp+0x520]` (`0x548981d`). `0x54897e0` reaches the staking writer
through `call 0x5605ee0` (`0x5489ea6`), the first edge of the chain the link-staking packet verifies.

The store block `0x5a05fce..0x5a06068` is straight-line fall-through. The dispatch call `0x5a055b0` and the layout-A call
`0x5a05fc9` are each covered by a non-catch LSDA row (`cleanup`, landing pads `0x5a063db` and `0x5a0658b`). So a panic in
the staking writer unwinds out of `0x5a04e40` through cleanup only; it never reaches `0x5a05fc9`, `0x5a06028` or
`0x5a06064`. The new `height`/`consensus_time` are therefore never even computed into the output buffer for a block that
panics in staking.

### 3. The live record is swapped only after apply returns

Both apply wrappers have the same shape. The serial wrapper `0x59ec200` (the one the write wrapper `0x4fcac10` calls)
takes `engine = [rcx+0x50]` (`0x59ec27f`), calls apply into a local stack buffer (`lea rdi,[rsp+0x2c0]` at `0x59ec29b`,
`call 0x56185e0` at `0x59ec2a8`, which forwards to `0x5a04e40` at `0x5618630`), then reads the live record
(`rax = [r13+0x450]` at `0x59ec2b4`, `rbx = [rax+0x28]` at `0x59ec2bb`) for the visor publish and the height-hash notice.
The in-place engine write — the store block through `rbp = &engine.record_slot` (`lea rbp,[r13+0x450]`, reloaded at
`0x59ec521`) at `0x59ecd2d..0x59ecd72` — sits entirely above the apply call site (`0x59ec2a8`), so it runs only after apply
returns normally. The rayon job closure `0x5443930` mirrors this: `engine = [rsi+0x50]` (`0x5443987`), apply into
`[rsp+0x2b8]` (`0x54439a2`/`0x54439ad`), then read `[rbp+0x450]->[+0x28]` (`0x54439b9`/`0x54439c0`).

Because the staking writer panics inside apply (section 2), neither wrapper reaches its post-apply install for the
panicking block.

## Reproduce

From the repository root (Python 3.12.3, Capstone 5.0.7):

```
python3 research/work-items/RE-008-node115-apply-block-height-order/verify.py
```

It recomputes every fact, compares the result with [records.json](records.json) and runs the controls. Run time is a
few seconds; peak RSS is about 2.5 GB. `--write` regenerates `records.json`. [offline.log](offline.log) is the recorded
run. The binary is never executed.

## Controls

Each mutated image goes through the full analysis with the digest check bypassed; a control must raise or change the
result.

| Control | Effect |
| --- | --- |
| height store `+0x28` -> `+0x20` at `0x5a06028` | rejected by the store witness |
| output-pointer load slot changed at `0x5a06001` | rejected by the witness |
| `apply -> staking` call retargeted at `0x5a055b0` | rejected by the edge witness |
| layout-A call NOPed at `0x5a05fc9` | rejected by the witness |
| staking first-edge call retargeted at `0x5489ea6` | rejected by the edge check |
| one ELF byte flipped | rejected by the SHA-256 check |

## Limitations and next step

- Scope is the ordering and store destinations on the slow-ABCI apply path. The full semantics of the apply body, the
  layout-A step, and the staking writer's own memory effects are out of scope.
- Not established here: whether the staking writer deep inside `0x54897e0` mutates a shared map structure in place (the
  link map at `exchange+0x40a0`) in a way that the whole-state snapshot read `0x4fc2330` could expose during the window,
  even though the record's `height`/`consensus_time` are not advanced. That snapshot serializes the whole state
  (RE-008-node115-panic-window-readers), so a half-updated map, if it is in the live state rather than a copy, could
  still be serialized. Determining copy-on-write vs. in-place for that map is the next bounded step.
- Not fully reversed: the exact structure written by the `0x80`-byte in-place install at `0x59ecd2d..0x59ecd72`
  (`[engine+0x450..+0x4d0]`). It is shown to be post-apply; its field meaning is open.
