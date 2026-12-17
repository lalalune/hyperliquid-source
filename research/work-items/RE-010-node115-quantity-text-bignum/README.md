# RE-010 #3924: Does the #115 quantity text from 9.26e77 up match `quantity_text`?

- Component ID: `action-dispatch` (issue #3924, task RE-010). This covers the
  quantity text helper `0x44a61d0` that the filled order item writes for
  `totalSz` and `avgPx`, for the binary64 values whose exact formatting runs
  the SSE shift loop of `Big32x40::mul_pow2` `0x167de30`.
- Target release and full SHA-256: Linux x86-64 node #115,
  `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: investigation base
  `38ea2d5bebba9dffb179aef42ad7de3485052142`. No reference source was used.
  The labels of the `core` functions come from the RE-002 source matches
  cited below.
- Claim status: `verify.py` re-derives the observations from the ELF: FDE
  bounds, the six refused instructions, the loop gate, the calls into
  `0x167de30` and the slots. It interprets `0x44a61d0` with
  `tools/x86_115.py` on 315 values and decodes the three refused register
  forms locally. Inferences are marked. Unknowns are listed under Results.
- Scope included: the helper's text for 315 values from 2^259 to `f64::MAX`
  (both signs), the vector loop boundary, a scalar-path consistency run, a
  shared-decoder run and six corruption controls, and a Rust test of
  `quantity_text` against all 315 texts.
- Scope excluded: the JSON writer around the helper, values below 2^259
  (covered by the 80 texts of
  [RE-010-node115-order-cancel-replies](../RE-010-node115-order-cancel-replies/README.md)),
  and any change to `tools/x86_115.py`.

[RE-010-node115-order-cancel-replies](../RE-010-node115-order-cancel-replies/README.md)
emulated the helper up to `1e77`. Larger values stopped at `movss xmm1, xmm3`
(`0x167df48`), so `quantity_text` relied on an inference for them. This
packet removes that limit.

## Reproduce

From the repository root on Linux x86-64, with Python 3.12.3, Capstone 5.0.7
and rustc 1.95.0 (59807616e 2026-04-14). The verifier runs in about 70 s.

```sh
p=research/work-items/RE-010-node115-quantity-text-bignum
python3 -B "$p/verify.py" > work/quantity-text-bignum.log && cmp work/quantity-text-bignum.log "$p/verify.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
CARGO_TARGET_DIR=work/target/action-dispatch cargo +1.95.0 test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test quantity_text_bignum
```

`verify.py --write` regenerates `quantity-text.tsv`. The default mode
requires the file to equal the derived table, then runs the consistency
checks and the controls. It exits nonzero if a control is accepted.

## Evidence

All addresses are linked ELF virtual addresses. FDE ranges are half-open.

| FDE | Role |
| --- | --- |
| `0x44a61d0..0x44a6312` | quantity helper: `{:.10}` through slot `0x64df6e8`, then the trim rules |
| `0x167bc20..0x167c039` | `float_to_decimal_common_exact` ([RE-002-node115-binary64-exact-format-source](../RE-002-node115-binary64-exact-format-source/README.md)) |
| `0x1683960..0x16848e3` | called once by `0x167bc20` through slot `0x64e1e80` |
| `0x1685bd0..0x1686057` | Dragon scaling body ([RE-002-node115-dragon-powers-source](../RE-002-node115-dragon-powers-source/README.md)) |
| `0x167de30..0x167e026` | `Big32x40::mul_pow2` ([RE-002-node115-big32-shift-source](../RE-002-node115-big32-shift-source/README.md)) |

### The refused instructions

The shared decoder refuses exactly six instructions in `0x167de30`, all in
the vector part of its bit-shift loop:

| VA | Bytes | Instruction | Shared decoder |
| --- | --- | --- | --- |
| `0x167df48` | `f30f10cb` | `movss xmm1, xmm3` | movss between registers |
| `0x167df4c` | `f30f10c2` | `movss xmm0, xmm2` | movss between registers |
| `0x167df6b` | `660fd2e1` | `psrld xmm4, xmm1` | undecodable opcode 0xf |
| `0x167df6f` | `660ff2e8` | `pslld xmm5, xmm0` | undecodable opcode 0xf |
| `0x167df73` | `660fd2d1` | `psrld xmm2, xmm1` | undecodable opcode 0xf |
| `0x167df7b` | `660ff2d8` | `pslld xmm3, xmm0` | undecodable opcode 0xf |

Observations about the loop, from the instructions `verify.py` checks:

- The gate is `dec rsi; cmp rsi, 8; jb 0x167dfa0` at `0x167df11..0x167df18`.
  `rsi` holds the digit count before the shift, so the vector loop runs when
  the number has at least nine 32-bit digits before the shift. A bit count of
  0 skips the bit-shift loop before this gate.
- `movd xmm2, r14d` and `movd xmm3, eax` load the bit count and 32 minus it.
  `xorps` clears `xmm0` and `xmm1`. The two `movss` copy the counts into
  their low dwords.
- Each round (`0x167df50..0x167df97`) computes 8 digits, 4 per XMM register:
  each digit shifted left by `xmm0` (the bit count), ORed with the digit
  below it shifted right by `xmm1` (32 minus the count). Four `movdqu` loads
  read the digits and their lower neighbours, two store the results, and
  `add r11, -8` steps down.
- The scalar loop `0x167dfa0..0x167dfc0` (`shl r9d, cl`, `shr esi, cl`)
  finishes the remaining digits. The shared decoder decodes it.

### Local decoding

`verify.py` wraps the shared decoder. Only when it refuses an instruction are
three register forms without REX decoded locally:

- `F3 0F 10 /r`, mod 3: `movss xmm, xmm` copies the low 32 bits and keeps
  the upper 96 bits of the destination.
- `66 0F D2 /r` and `66 0F F2 /r`, mod 3: `psrld` and `pslld` shift each 32-bit
  lane by the count in the low 64 bits of the source. A count above 31
  clears the lanes.

A subclass of `x86_115.Machine` executes these three forms. Every other
instruction, including `movd`, `movdqu` and `por`, runs in the shared
interpreter. `tools/x86_115.py` is unchanged.

### Calls into `mul_pow2`

Slot `0x64e1eb8` holds RELATIVE `0x167de30`. Every run makes the same five
calls through it, once each:

| Call | Form | Caller | Calls in the vector loop |
| --- | --- | --- | ---: |
| `0x1683abb` | `call qword ptr [rip -> 0x64e1eb8]` | `0x1683960` | 0 |
| `0x1683ebe` | `call r14` | `0x1683960` | 312, from 2^259 + 1 ulp |
| `0x1683ee2` | `call r14` | `0x1683960` | 312, from 2^259 + 1 ulp |
| `0x1683f06` | `call r14` | `0x1683960` | 312, from 2^259 + 1 ulp |
| `0x1685dbd` | `call qword ptr [rip -> 0x64e1eb8]` | `0x1685bd0` | 256, from `1e111` |

`r14` is loaded from the slot at `0x1683eaf`. No other instruction between
that load and `0x1683f06` names `r14`.

Inference, from the RE-002 source matches and the arguments seen in the
runs: `0x1683960` is the Dragon exact formatter. `0x1683abb` shifts the
mantissa by the binary exponent. The three `r14` calls shift the scale by 1,
2 and 3 bits (scale times 2, 4 and 8). `0x1685dbd` is the power-of-two half
of the 10^k scaling, with shift k.

### Vectors

`tools/x86_115.py` interprets `0x44a61d0` with `rdi` pointing to a 24-byte
`String` slot and the value in `xmm0`.

- RELATIVE slots read their addends. `memcpy`, `memmove` and `memset` are
  served through their dynamic relocations. The allocator slots are served by
  a bump allocator as `malloc`, `realloc` and `sdallocx`, as in the earlier
  packet. The other three allocator slots stop the run.
- The helper must return `rdi`. Afterwards the only live block must be the
  returned `String` buffer, with its capacity as size.

`quantity-text.tsv` lists 315 rows. `rounds` counts the vector loop rounds of
each run.

| Rows | Values |
| ---: | --- |
| 5 | 2^259, 2^259 + 1 ulp, `1e77`, `9e77`, `9.3e77` |
| 231 | `1e78` to `1e308` |
| 49 | 2^260 to 2^1012 in steps of 16, and 2^1023 |
| 24 | bit patterns from SHA-256, with exponents from 2^259 to 2^1023 |
| 2 | `f64::MAX` and its predecessor |
| 4 | `-1e78`, -(2^259 + 1 ulp), `-1e300`, `-f64::MAX` |

The vectors show:

- The vector loop first runs at bit pattern `0x5020000000000001`, the
  successor of 2^259 (about 9.2634e77). At that value the call at `0x1685dbd`
  shifts by 78 instead of 77, and the three scale shifts work on nine
  digits. 2^259 itself, `1e77` and `9e77` do not reach the loop.
- 312 rows reach the loop, with 2,240 rounds in all. The loop runs with
  every bit count from 1 to 31 and with 9 to 32 digits.
- For every row, the number of rounds equals the sum of
  `floor((digits - 1) / 8)` over the calls that pass the gate.
- Every text equals Python's correctly rounded `'%.10f'` with the helper's
  trim rules. Large values are integers, so each text is the exact decimal
  value followed by `.0`. For example, `1e78` gives
  `1000000000000000008493621433689702976148869924598760615894999102702796905906176.0`.
- Negative values give the same digits after a `-`.

Consistency checks:

- With the `jb` at `0x167df18` replaced by `jmp 0x167dfa0; nop`
  (`e98300000090`), all 315 texts are unchanged and no vector round runs.
  The locally decoded vector loop therefore gives the same digits as the
  scalar loop that the shared decoder handles.
- Without the local forms, the 312 loop rows stop at `0x167df48` with
  "movss between registers". The other 3 rows give the same texts.

The six controls each run 16 loop rows, and every control changes or stops
all 16:

- Target bytes: `movss xmm1, xmm2` at `0x167df48`, `psrld xmm4, xmm0` at
  `0x167df6b` and `pslld xmm3, xmm1` at `0x167df7b`.
- Local semantics: `movss` reading dword 1, the two shift directions
  swapped, and the shift count masked to 4 bits.

## Implementation and comparison

`quantity_text` in `src/action-dispatch/src/reply.rs` is unchanged:
`format!("{value:.10}")`, the trim loop and the `-0.0` rule.

`src/action-dispatch/tests/quantity_text_bignum.rs` (MIT) reads
`quantity-text.tsv`:

- `quantity_text` must give all 315 texts, and 312 rows must have vector
  rounds.
- `quantity_text(-f64::MAX)` must equal the `max` text with a `-`.
- Three other renderers must each miss at least one loop row: shortest
  Display padded with `.0`, the untrimmed `{:.10}` and `{:e}`. The `1e78`
  row differs from the shortest digits after the 17th character.

Result: the Rust model gives the target's text on every row. No model
change was needed.

## Results and limitations

Change types: non-ui

Test results: on base `38ea2d5be`, `verify.py` passed with 315 rows, 312
loop rows, both consistency checks and 6 of 6 controls rejected
(`verify.log`). The `quantity_text_bignum` test passed 2 tests. The
`replies` (8) and `order_statuses` (4) tests still pass.

Proof of change: before this packet, values from 2^259 + 1 ulp up had no
target-derived text, and the shared decoder stops on all 312 loop rows. The
controls show that the texts depend on the vector loop's target bytes and
on the local semantics.

Runtime logs: `verify.log` is the complete offline output. The node and
visor were not executed. No network, keys or chain actions were used.

- Counts: 6 locally decoded instructions in 3 forms, 5 call sites into
  `0x167de30`, 315 rows (312 on the vector path, 2,240 rounds), 31 of 31
  bit counts, 2 consistency checks and 6 controls.
- Limit: the rows are samples. They cover every decimal power from `1e78`
  to `1e308` and every bit count of the loop, not every bit pattern.
- Limit: only register forms without REX are decoded locally. All six
  refused instructions have that form.
- Unknown: whether any value below 2^259 reaches the vector loop. None of
  the 80 texts of the earlier packet does, including `5e-324` and `1e-300`.
- No progress gate is requested.

Next question: which `0x2c28f20` paths store order item tags 2 and 3
(`waitingForFill`, `waitingForTrigger`), and from which placement byte? See
the next question of
[RE-010-node115-order-status-writers](../RE-010-node115-order-status-writers/README.md).
