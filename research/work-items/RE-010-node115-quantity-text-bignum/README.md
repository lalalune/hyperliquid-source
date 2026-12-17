# RE-010 #3924: Does the #115 quantity text on the SSE shift loop of `0x167de30` match `quantity_text`?

- Component ID: `action-dispatch` (issue #3924, task RE-010). This covers the
  quantity text helper `0x44a61d0` that the filled order item writes for
  `totalSz` and `avgPx`, for the binary64 values whose exact formatting runs
  the SSE shift loop of `Big32x40::mul_pow2` `0x167de30`: values from
  2^259 + 1 ulp up, and values below 1 whose Grisu attempt gives up with a
  Dragon operand of nine digits (at most 2^-286, about 8.04e-87).
- Target release and full SHA-256: Linux x86-64 node #115,
  `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: investigation base
  `38ea2d5bebba9dffb179aef42ad7de3485052142`. No reference source was used.
  The labels of the `core` functions come from the RE-002 source matches
  cited below.
- Claim status: `verify.py` re-derives the observations from the ELF: FDE
  bounds, the six refused instructions, the loop gate, every instruction
  that names the `mul_pow2` slot, the Dragon sign branches and k estimate,
  the Grisu exits and the slots. It interprets `0x44a61d0` with
  `tools/x86_115.py` on 342 values and decodes the three refused register
  forms locally. Inferences are marked. Unknowns are listed under Results.
- Scope included: the helper's text for 342 values (315 from 2^259 to
  `f64::MAX` and 27 below 1, both signs), the loop boundary on both
  exponent paths, a search of the k = -87 values, a scalar-path consistency
  run, a shared-decoder run and six corruption controls, and a Rust test of
  `quantity_text` against all 342 texts.
- Scope excluded: the JSON writer around the helper, values above 2^-286 and
  below 2^259 + 1 ulp (they do not reach the loop below 1 by the digit count
  arithmetic; from 1 up this is inferred, see
  [Values below 1](#values-below-1)), and any change to `tools/x86_115.py`.

[RE-010-node115-order-cancel-replies](../RE-010-node115-order-cancel-replies/README.md)
emulated the helper up to `1e77`. Larger values stopped at `movss xmm1, xmm3`
(`0x167df48`), so `quantity_text` relied on an inference for them. This
packet removes that limit.

## Correction after the round-2 review

The first version of this packet said that the loop first runs at
2^259 + 1 ulp, that the 80 texts of the earlier packet cover all values
below 2^259, and that five calls reach `0x167de30`. Two reviewers ran this
packet's own `emulate()` on values below 1 and showed otherwise. Their
results reproduce on #115:

- `0x1683960` has a sixth call into `0x167de30`, at `0x1683ae5` (return
  `0x1683aeb`). It runs when the binary exponent is negative.
- Values below 1 whose Grisu attempt gives up, subnormals included, reach
  the vector loop through `0x1685dbd`. With the shared decoder alone they
  stop at `0x167df48`. None of the 80 earlier texts is such a value.

This version adds the call site, 20 rows below 1 and the static checks
behind them. The boundary at 2^259 + 1 ulp now holds only for values of
1 and above. The Rust model was not changed: it already gives `0.0` for
these values.

## Correction after the round-3 review: the Grisu exit

The round-2 version said that the rows below 1 that do not stop on
vfrac == 0 get their result from `possibly_round` called at `0x1683246`, and
`verify.py` checked only that instruction. A reviewer replaced each call
site with `ud2` and showed that no row runs `0x1683246`, while 14 rows halt
at `0x168317a`. This reproduces on #115: `0x1682ee0` calls `0x1686300`
twice, and the rows below 1 reach it through the exp <= limit exit
`jle 0x1683143` at `0x16830a1`, with len 0. `verify.py` now checks both call
sites and the branches to them, and records the return address of every
`possibly_round` call in every run. The texts and round counts did not
change.

## Correction after the round-3 review: the boundary below 1

The round-2 version said that below 1 only values up to 2^-290 (k <= -88)
reach the loop, because above 2^-290 the operand at `0x1685dbd` has at most
8 digits. That is wrong. For k = -87 the operand mant * 5^87 reaches 2^256,
nine digits, when the decoded mantissa is at least 17917957937422434
(significand about 1.98929 or more). A reviewer found k = -87 values whose
Grisu product has vfrac == 0 and ran them through this packet's `emulate()`:
they run one vector round. This reproduces on #115. This version restates
the condition, adds 7 rows and checks the digit count of every Dragon row.
The texts are still `0.0`, and `quantity_text` is unchanged.

## Reproduce

From the repository root on Linux x86-64, with Python 3.12.3, Capstone 5.0.7
and rustc 1.95.0 (59807616e 2026-04-14). The verifier runs in about 90 s.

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
| `0x1682ee0..0x16832e8` | Grisu `format_exact_opt`, slot `0x64e1e70` ([RE-002-node115-grisu-render-kernels](../RE-002-node115-grisu-render-kernels/README.md)) |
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

Slot `0x64e1eb8` holds RELATIVE `0x167de30`. In `0x1683960` and
`0x1685bd0`, exactly four instructions name it: the calls at `0x1683abb`,
`0x1683ae5` and `0x1685dbd`, and the `r14` load at `0x1683eaf`. The 315
rows from 2^259 up make five calls through it, once each. The 23 rows below
1 that reach `0x1683960` make two, at `0x1683ae5` and `0x1685dbd`:

| Call | Form | Caller | Rows | Calls in the vector loop |
| --- | --- | --- | ---: | ---: |
| `0x1683abb` | `call qword ptr [rip -> 0x64e1eb8]` | `0x1683960` | 315 | 0 |
| `0x1683ae5` | `call qword ptr [rip -> 0x64e1eb8]` | `0x1683960` | 23 | 0 |
| `0x1683ebe` | `call r14` | `0x1683960` | 315 | 312, from 2^259 + 1 ulp |
| `0x1683ee2` | `call r14` | `0x1683960` | 315 | 312, from 2^259 + 1 ulp |
| `0x1683f06` | `call r14` | `0x1683960` | 315 | 312, from 2^259 + 1 ulp |
| `0x1685dbd` | `call qword ptr [rip -> 0x64e1eb8]` | `0x1685bd0` | 338 | 275: 256 from `1e111`, 19 below 1 |

`r14` is loaded from the slot at `0x1683eaf`. No other instruction between
that load and `0x1683f06` names `r14`.

The sign branches of `0x1683960`, read from the bytes:

- `test rsi, rsi; js 0x1683ad8` at `0x1683aaf` tests the binary exponent.
  If it is not negative, `0x1683abb` shifts the bignum at `rbp-0x108`. If
  it is negative, `neg esi` and `0x1683ae5` shift the bignum at `rbp-0x1b0`.
- `test si, si` on k (`0x1683ac4`, `0x1683aee`) then selects the argument of
  the call through slot `0x64e1f50` (`0x1685bd0`) at `0x1683b01`:
  `rbp-0x1b0` with k if k is not negative, else `rbp-0x108` with `-k`.
- k is computed at `0x16839ba..0x16839ea`: `bsr` of the mantissa minus 1
  gives its bit count, and `((exp + nbits) * 0x4d104d42) >> 32` gives k.
  With the mantissa and exponent of the RE-002 `decode` rule (an
  inference), the emulated shift at `0x1685dbd` equals |k| on all 338 rows
  that reach it. The digit count there equals that of mant * 2^exp * 5^-k
  for k < 0 and 2^-exp * 5^k for k >= 0 (powers of 2 only when the
  exponent is positive) on all 338 rows.

Inference, from the RE-002 source matches and the arguments seen in the
runs: `0x1683960` is the Dragon exact formatter, `rbp-0x108` holds the
mantissa and `rbp-0x1b0` the scale. `0x1683abb` shifts the mantissa by the
binary exponent and `0x1683ae5` shifts the scale, 1, by its negation. The
three `r14` calls shift the scale by 1, 2 and 3 bits (scale times 2, 4 and
8). `0x1685dbd` is the power-of-two half of the 10^|k| scaling: it shifts
5^k times the scale when k >= 0, and 5^-k times the mantissa when k < 0.

### Vectors

`tools/x86_115.py` interprets `0x44a61d0` with `rdi` pointing to a 24-byte
`String` slot and the value in `xmm0`.

- RELATIVE slots read their addends. `memcpy`, `memmove` and `memset` are
  served through their dynamic relocations. The allocator slots are served by
  a bump allocator as `malloc`, `realloc` and `sdallocx`, as in the earlier
  packet. The other three allocator slots stop the run.
- The helper must return `rdi`. Afterwards the only live block must be the
  returned `String` buffer, with its capacity as size.

`quantity-text.tsv` lists 342 rows. `rounds` counts the vector loop rounds of
each run.

| Rows | Values |
| ---: | --- |
| 5 | 2^259, 2^259 + 1 ulp, `1e77`, `9e77`, `9.3e77` |
| 231 | `1e78` to `1e308` |
| 49 | 2^260 to 2^1012 in steps of 16, and 2^1023 |
| 24 | bit patterns from SHA-256, with exponents from 2^259 to 2^1023 |
| 2 | `f64::MAX` and its predecessor |
| 4 | `-1e78`, -(2^259 + 1 ulp), `-1e300`, `-f64::MAX` |
| 6 | `v0-*`: five values below 1 from the review, two of them subnormal, and the predecessor of the first |
| 9 | `5e-87`, `5e-88`, `5e-96`, `5e-100`, `5e-200`, `5e-300`, `5e-308`, `5e-320`, `5e-323` |
| 2 | `1e-300` and `5e-324` |
| 6 | `v0-k87-*`: the four k = -87 values with nine digits that give up, and the largest vfrac == 0 value below the nine-digit mantissa in the top binade |
| 1 | `pow2-m286`, 2^-286, the largest value with k = -87 |
| 4 | `-5e-88`, `-5e-323`, `-v0-k87-4.0018e-87` and the negative of the first subnormal `v0-*` row |

The vectors show:

- From 1 up, the vector loop first runs at bit pattern
  `0x5020000000000001`, the successor of 2^259 (about 9.2634e77). At that
  value the call at `0x1685dbd` shifts by 78 instead of 77, and the three
  scale shifts work on nine digits. 2^259 itself, `1e77` and `9e77` do not
  reach the loop.
- 331 rows reach the loop, with 2,270 rounds in all: 312 rows from
  2^259 + 1 ulp up (2,240 rounds) and 19 rows below 1 (30 rounds). The loop
  runs with every bit count from 1 to 31 and with 9 to 32 digits.
- For every row, the number of rounds equals the sum of
  `floor((digits - 1) / 8)` over the calls that pass the gate.
- Every text equals Python's correctly rounded `'%.10f'` with the helper's
  trim rules. Large values are integers, so each text is the exact decimal
  value followed by `.0`. For example, `1e78` gives
  `1000000000000000008493621433689702976148869924598760615894999102702796905906176.0`.
  Every row below 1 gives `0.0`.
- Negative values give the same digits after a `-`, and `0.0` below 1.

### Values below 1

`0x1682ee0` (Grisu) is tried first. `verify.py` checks these exits in its
bytes:

- `and r13, rax` at `0x1682fb7` masks the fraction bits (vfrac). If they are
  zero, `je 0x1682fde` leads to `cmp r15, 0xa; ja 0x1682ff2` and the only
  None store of the function, `mov qword ptr [rax], 0` at `0x1682ff6`.
  `0x1682fde` follows an unconditional `jmp`, and only that `je` targets it.
- `cmp r8w, bx; jle 0x1683143` at `0x16830a1` is the exit for exp <= limit.
  `0x1683143` computes v.f / 10 (`0xcccccccccccccccd`, `shr rax, 3`) and
  calls `possibly_round` `0x1686300` (RE-002 name) at `0x168317a` with len 0
  (`xor ecx, ecx`). The call returns to `0x168317f`.
- The other call to `0x1686300` is at `0x1683246` (return `0x168324b`). It
  is reached by `jmp` from `0x16831ba` in the integral part and from the
  fraction loop at `0x1683228`.
- `jne 0x1682ff2` at `0x16831ec` is the only other branch to the None store.

Inference from the RE-002 source match: the `0x168317a` exit is taken when
Grisu cannot produce one digit, and `possibly_round` then returns an empty
result or gives up. `0x1683246` is the buffer-full call, and `0x16831ec` is
the fraction loop's give-up.

`verify.py` records which of these exits each run takes, with the return
address of each `possibly_round` call. No row runs `0x1683246`. The 315 rows
from 2^259 up give up through the None store without vfrac == 0, so through
`0x16831ec`. The 27 rows below 1:

| Rows | Grisu exit | `0x1685dbd` shift, digits | Rounds |
| --- | --- | --- | ---: |
| `v0-1.1008e-88` (`2dac0794d9d40e96`), `v0-4.75e-88` | vfrac == 0 | 88, 9 | 1 |
| `v0-4.35e-308` (`001f48593f5930ef`) | vfrac == 0 | 308, 25 | 3 |
| `v0-sub-2.92e-310` (`000035ba0d41e3e5`) and its negative | vfrac == 0 | 310, 24 | 2 |
| `v0-sub-8.89e-310` (`0000a3af39f3d8f1`) | vfrac == 0 | 309, 24 | 2 |
| `v0-k87-4.0018e-87` (`2dffd7b56e8ff1ac`) and its negative, `v0-k87-8.0035e-87` (`2e0fd7b56e8ff1ac`), `v0-k87-8.0204e-87` (`2e0fe8dee93c62dc`), `v0-k87-8.0287e-87` (`2e0ff167ead74639`) | vfrac == 0 | 87, 9 | 1 |
| `v0-k87-8d-7.9951e-87` (`2e0fcf2c6cf50e4f`) | vfrac == 0 | 87, 8 | 0 |
| `5e-87` | `0x168317a`, gives up | 87, 8 | 0 |
| `5e-88` and its negative, `5e-100` | `0x168317a`, gives up | 88 or 100, 9 | 1 |
| `5e-96` | `0x168317a`, gives up | 96, 9 | 0 |
| `5e-200`, `5e-300`, `5e-323` and its negative | `0x168317a`, gives up | 200 to 323, 17 to 24 | 2 |
| `5e-308` | `0x168317a`, gives up | 308, 25 | 3 |
| `5e-320` | `0x168317a`, gives up | 320, 24 | 0 |
| `below-v0-1.1008e-88` (`2dac0794d9d40e95`), `1e-300`, `5e-324`, `pow2-m286` | `0x168317a`, returns a result | no call | 0 |

All 23 rows that reach `0x1683960` take the negative-exponent branch: their
first call is `0x1683ae5` on the one-digit scale, then `0x1685dbd` with
shift -k. None makes the three `r14` calls.

- `5e-87` and `5e-88` bracket the digit gate on this path: 8 digits at shift
  87 skip the vector loop, 9 digits at shift 88 run one round. At the same
  shift 87, `v0-k87-8d-7.9951e-87` (mantissa 17907027983080606) has 8 digits
  and `v0-k87-8.0035e-87` (mantissa 17925797044020056) has 9 and runs one
  round.
- `5e-96` and `5e-320` reach 9 and 24 digits, but their shifts are multiples
  of 32. The bit count is 0, so the bit-shift loop does not run.
- `below-v0-1.1008e-88`, one ulp below `v0-1.1008e-88`, makes no Dragon
  call.

The digit count at `0x1685dbd` decides the gate. Below 1 the operand is
mant * 5^-k, and `verify.py` checks with exact integers that it has nine
digits (at least 2^256) for every normal mantissa when k <= -88, for none
when k >= -86, and for k = -87 exactly when the mantissa is at least
17917957937422434. By the k estimate at `0x16839d6`, k = -87 covers
(2^-290, 2^-286]. Below 1 the `r14` calls need a value of roughly 1e-10 or
more (`0.5` and `5.0` make them on 2 digits, `5e-11` makes none). At that
size the scale 2^-exp has at most 3 digits. So below 1, a value reaches the
loop when Grisu gives up, the operand has nine digits (k <= -88, up to
2^-290 and subnormals included, or k = -87 with that mantissa, up to 2^-286,
about 8.04e-87), and -k is not a multiple of 32. The `r14` and scale
statements are inferred from the source structure and the rows.

Which k = -87 values with nine digits give up? `verify.py` reads the 81
cached powers at `0x478770` (slot `0x64e1f48`), checks the Grisu scaling in
the bytes of `0x1682f2d..0x1682fa8`, and models the Grisu decision for
values whose first digit lies below the limit: the vfrac == 0 exit, then the
`possibly_round` tests of the RE-002 source match. The model predicts the
emulated exit of all 27 rows below 1. In each of the four k = -87 binades
with a nonzero fraction, the cached power and the fraction width are fixed
(entry 50; widths 47 to 44 bits). The search solves vfrac == 0 as a modular
condition on the mantissa, and the rounding tests give the same decision at
both ends of the nine-digit range (round down in the first three binades,
round up in the fourth), so nothing between them gives up. The four powers
of two 2^-289 to 2^-286 do not give up. The search finds exactly four
positive values, the `v0-k87-*` rows with nine digits. Each runs one vector
round. This completeness result rests on the decision model, an inference
checked on the 27 rows, not on an exhaustive emulation.

The digits these rows compute lie below the 10^-10 limit, so the helper
prints `0.0` whatever the loop computes. The texts of the 19 loop rows below
1 therefore show that the path is reached and returns. They do not show the
loop's arithmetic. Under each of the six controls below, all 19 keep their
texts and round counts.

Consistency checks:

- With the `jb` at `0x167df18` replaced by `jmp 0x167dfa0; nop`
  (`e98300000090`), all 342 texts are unchanged and no vector round runs.
  The locally decoded vector loop therefore gives the same digits as the
  scalar loop that the shared decoder handles.
- Without the local forms, the 331 loop rows stop at `0x167df48` with
  "movss between registers". The other 11 rows give the same texts.

The six controls each run 16 loop rows from 2^259 + 1 ulp up, and every
control changes or stops all 16:

- Target bytes: `movss xmm1, xmm2` at `0x167df48`, `psrld xmm4, xmm0` at
  `0x167df6b` and `pslld xmm3, xmm1` at `0x167df7b`.
- Local semantics: `movss` reading dword 1, the two shift directions
  swapped, and the shift count masked to 4 bits.

## Implementation and comparison

`quantity_text` in `src/action-dispatch/src/reply.rs` is unchanged:
`format!("{value:.10}")`, the trim loop and the `-0.0` rule.

`src/action-dispatch/tests/quantity_text_bignum.rs` (MIT) reads
`quantity-text.tsv`:

- `quantity_text` must give all 342 texts, and 331 rows must have vector
  rounds.
- `quantity_text(-f64::MAX)` must equal the `max` text with a `-`.
- The 27 rows below 1 (19 with vector rounds) must all give `0.0`. For the
  4 negative rows, `{:.10}` gives `-0.0000000000`, so their text depends on
  the `-0.0` rule.
- Three other renderers must each miss at least one loop row: shortest
  Display padded with `.0`, the untrimmed `{:.10}` and `{:e}`. The `1e78`
  row differs from the shortest digits after the 17th character.

Result: the Rust model gives the target's text on every row. No model
change was needed.

## Results and limitations

Change types: non-ui

Test results: on base `38ea2d5be`, `verify.py` passed with 315 rows, 312
loop rows, both consistency checks and 6 of 6 controls rejected. The
`quantity_text_bignum` test passed 2 tests. The `replies` (8) and
`order_statuses` (4) tests still passed. After the round-2 correction, on
base `099b828aa`, `verify.py` passed with 335 rows, 326 loop rows, both
consistency checks and 6 of 6 controls rejected, and
`quantity_text_bignum` passed 3 tests. After the round-3 Grisu exit
correction, on base `dfc4badd5`, `verify.py` passed with the same counts and
the recorded exits. After the round-3 boundary correction, on base
`2ad3d3c36`, `verify.py` passed with 342 rows, 331 loop rows, the k = -87
search, both consistency checks and 6 of 6 controls rejected (`verify.log`),
and `quantity_text_bignum` passed 3 tests.

Proof of change: before this packet, values from 2^259 + 1 ulp up had no
target-derived text, and the shared decoder stops on all 312 of those loop
rows. The controls show that their texts depend on the vector loop's target
bytes and on the local semantics. The 19 loop rows below 1 also stop the
shared decoder at `0x167df48`. Before the correction they had no
target-derived text.

Runtime logs: `verify.log` is the complete offline output. The node and
visor were not executed. No network, keys or chain actions were used.

- Counts: 6 locally decoded instructions in 3 forms, 6 call sites into
  `0x167de30`, 342 rows (331 on the vector path, 2,270 rounds), 31 of 31
  bit counts, 2 consistency checks and 6 controls.
- Limit: the rows are samples. They cover every decimal power from `1e78`
  to `1e308` and every bit count of the loop, not every bit pattern.
- Limit: the 19 loop rows below 1 print `0.0` whatever the loop computes,
  so they do not test its arithmetic.
- Limit: the digit counts below 1 are exact arithmetic on the RE-002
  `decode` rule, which the emulated shifts and sizes confirm on 338 rows.
  That no value from 1 up to 2^259 reaches the loop is inferred from the k
  estimate and the source structure. The k = -87 search relies on the Grisu
  decision model. No exhaustive run was made.
- Limit: only register forms without REX are decoded locally. All six
  refused instructions have that form.
- Answered after the round-2 and round-3 reviews: values below 2^259 do
  reach the vector loop. None of the 80 texts of the earlier packet does,
  including `5e-324` and `1e-300`, but values below 1 whose Grisu attempt
  gives up with a nine-digit operand do: up to 2^-290, and four values (with
  their negatives) between 2^-290 and 2^-286.
- No progress gate is requested.

Next question: which `0x2c28f20` paths store order item tags 2 and 3
(`waitingForFill`, `waitingForTrigger`), and from which placement byte? See
the next question of
[RE-010-node115-order-status-writers](../RE-010-node115-order-status-writers/README.md).
