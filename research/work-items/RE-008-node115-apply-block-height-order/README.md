# RE-008: when does node #115 advance block height and consensus_time, relative to the staking action?

- Component ID: `staking` (issue #3928). This answers the open item left by
  [RE-008-node115-panic-window-readers](../RE-008-node115-panic-window-readers/README.md) and
  [RE-008-node115-panic-exit-paths](../RE-008-node115-panic-exit-paths/README.md): whether the block that panics in the
  link-staking writer has already advanced the engine record's `height` (`+0x28`) or `consensus_time` (`+0x60/+0x68`)
  before the panic, which decides whether the `visor_abci_state.json` written during the exit window reports a block
  that never completed.
- Target: node #115 `artifacts/node/115/hl-node`, 105,896,032 bytes, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The imported `Image` checks size and digest.
- Claim status: instruction bytes, FDE extents, LSDA call-site rows, reaching definitions on the FDE CFG and stack
  offsets from the register flow are observations. "engine", "record", "output buffer", "dispatch result", "Vec",
  "staging buffer" and "`Option::take`" are inferred labels. The binary was not executed.
- Reused code: `Image` (ELF, FDE, LSDA and relocation views), `REG64` and `PIN` are imported from
  [RE-008-node115-link-staking-second-write-exits/verify.py](../RE-008-node115-link-staking-second-write-exits/verify.py).
- Corrections after the review of the first version (`40ef47fa6e`):
  - findings 3 and 6 (commit `3a5a60413d`): the store block at `0x59ecd2d` writes a stack buffer, not the engine
    (section 2);
  - findings 2 and 5 (this commit): apply's output words `+0x28` and `+0x60` are fields of two `Vec` values, not the
    new height and consensus_time (section 1).

## Answer

Withdrawn. The first version answered "No". It read apply's output words `+0x28` and `+0x60` as the new block height
and consensus_time, ordered them after the action dispatch, and read the store block at `0x59ecd2d` as a post-apply
install of the record. Sections 1 and 2 show that both readings are wrong, so that answer has no support left. The
next commit answers the question again from what writes the live record `[engine+0x450]` before the dispatch (review
findings 1 and 4).

### 1. Apply's output words `+0x18..+0x30` and `+0x60..+0x78` are `Vec` fields

The apply body `0x5a04e40` is called as `apply(out, engine, block)`. It saves `out` at `[rsp+0x1b0]` (`0x5a04e57`) and
reloads it into `rax` at `0x5a06001`. On the FDE CFG that load is the only definition of `rax` reaching the stores
below, and the register flow resolves `rax` there to `out`.

| Output words | Copied from | What it is |
| --- | --- | --- |
| `out+0x18..+0x30` (`0x5a06034`, `0x5a06028`) | `[rsp+0x260..+0x278]`, the 24-byte value that `0x5b785d0` builds through its `rdi` (call `0x5a05591`) | `Vec{cap, ptr, len}` of `0x38`-byte elements. The empty form `0x5b785d0` writes is `{0, 8, 0}` (`0x5b786cb`, `0x5b786d2`, `0x5b786df`, through `r15 = rdi`), and the serial wrapper frees `cap * 0x38` bytes at `ptr = out+0x20` (`0x59ed077..0x59ed092`). `out+0x28` is its length. |
| `out+0x30..+0x78` (`0x5a06058..0x5a06070`) | bytes `0..0x48` of the dispatch result `[rsp+0x160]` (dispatch call `0x5a055b0`, `rdi = rsp+0x160`) | `out+0x60..+0x78` is result `+0x30..+0x48`, a `Vec{cap, ptr, len}` of `0x68`-byte elements. Apply walks `ptr = +0x38` over `len = +0x40` elements with stride `0x68` (`0x5a058d0..0x5a05906`, unrolled four times: loads at `+0`, `+0x68`, `+0xd0`, `+0x138`, step `0x1a0`). The serial wrapper walks `out+0x68` over `out+0x70` elements of `0x68` bytes and frees `cap = out+0x60` times `0x68` (`0x59ed0f8..0x59ed13d`). |

The stack offsets are taken from the register flow's tracked `rsp`, not from instruction text alone: the serial
wrapper's output buffer is `[rsp+0x2c0]` (`0x59ec29b`), and its drop offsets above are relative to that base.

The layout-A step `0x5a07ec0` stores to its first argument `+0x60` at `0x5a083ee` and `0x5a08506`. Each is a 16-byte copy
of `[rsp+0x108]` inside a larger stack block copy, through `rbx` (whose only reaching definition is `mov rbx, rdi` at
`0x5a07ed4`). Nothing here identifies it as a time.

None of these output words is the block height or the consensus time.

### 2. The serial wrapper's store block writes a stack buffer, not the engine

The serial wrapper `0x59ec200` (the one the write wrapper `0x4fcac10` calls) takes `engine = [rcx+0x50]` (`0x59ec27f`),
calls apply into a local stack buffer (`lea rdi,[rsp+0x2c0]` at `0x59ec29b`, `call 0x56185e0` at `0x59ec2a8`, which
forwards to `0x5a04e40` at `0x5618630`), then reads the live record (`rax = [r13+0x450]` at `0x59ec2b4`,
`rbx = [rax+0x28]` at `0x59ec2bb`). The rayon job closure `0x5443930` also calls apply through `0x56185e0` (`0x54439ad`).

The store block `0x59ecd28..0x59ecd72` is not an engine write:

- the only definition of `rbp` that reaches `0x59ecd2d` on the FDE CFG (with landing-pad edges) is
  `lea rbp, [rsp+0x48]` at `0x59ecc67`, and `0x59ecc67` dominates the block. The register flow resolves every store
  base in the block to the stack. So the destination is a stack buffer.
- the source is `r12 = r13 + 8` (`0x59ecc63`), with `r13 = [rsp+0xc0]` (`0x59ecc4d`) and `[rsp+0xc0] = [env+0x30]`
  (`0x59ec24f`, `0x59ec253`), where `env` is the wrapper's `rcx` argument. The block copies `0x78` bytes.
- then `0x59ecd83` stores `0x8000000000000000` through `rcx = r13` (`0x59ecd76`), the old `[env+0x30]` pointer.
  Inference: an `Option::take` of a value behind `[env+0x30]` (niche `0x8000000000000000`) into a stack local.
  [RE-017-abci-post-root-115](../RE-017-abci-post-root-115/README.md) binds the same instructions as its bridge
  staging base (`0x59ecc67`) and staging tail (`0x59ecd2d`).

The wrapper has no store through a `+0x450` displacement at all, so nothing here swaps the record slot after apply.

## Reproduce

From the repository root (Python 3.12.3, Capstone 5.0.7):

```
python3 research/work-items/RE-008-node115-apply-block-height-order/verify.py
```

It recomputes every fact, compares the result with [records.json](records.json) and runs the controls. Run time is a
few seconds; peak RSS is under 1 GB. `--write` regenerates `records.json`. [offline.log](offline.log) is the recorded
run. The binary is never executed.

## Controls

Each control mutates target bytes in memory (the parsed FDE table is reused) and goes through the full analysis; it
must be rejected. `records.json` names the check that rejected it.

| Control | Rejected by |
| --- | --- |
| `mov rcx,[rsp+0x258]` at `0x5a06009` turned into `mov rax,[rsp+0x258]` | `output_words` (reaching definition of `rax`) |
| empty `Vec` pointer `8` -> `0x10` at `0x5b786d2` | `witness` |
| serial drop element size `0x38` -> `0x30` at `0x59ed08c` | `witness` |
| staging base `lea rbp,[rsp+0x48]` NOPed at `0x59ecc67` | `witness` |
| `mov rbp, rax` planted at `0x59ecd1e` in the staging loop | `serial_staging` |
| one ELF byte flipped | SHA-256 |

## Limitations and next step

- The element types of the two `Vec`s, and the value staged behind `[env+0x30]`, are not identified.
- The register flow assumes that stack words are not rewritten by callees between their definition and use; it does
  not check whether their addresses escape.
- Next bounded step: answer the question again from what writes the live record `[engine+0x450]` before the action
  dispatch, starting with the begin step `0x5483850` called at `0x5a04fe9`
  ([RE-008-height-advance-115](../RE-008-height-advance-115/README.md) maps its height store).
