# RE-004: How does the #115 exact-precision formatter `0x167bc20` round ties?

- Component ID: RE-004 `assets`, fixed-point quantities
  ([#3908](https://github.com/lalalune/hyperliquid-source/issues/3908)).
- Target release and full SHA-256: Linux x86-64 node #115,
  `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: based on `58d3a2fd1f`. No reference source
  was used. The labels of the `core` functions come from the RE-002 source and
  link matches cited below. `verify.py` and the Rust test are new MIT code.
- Claim status: observation for the FDE extents, slots, instruction bytes and
  everything `verify.py` interprets: the 166 texts, the path and epilogue branch
  of every run, the Grisu arguments, the controls. Inference, marked where used:
  the source names of the branches and the arithmetic remark on tie digits.
- Scope included: `float_to_decimal_common_exact<f64>` `0x167bc20` run from its
  entry with its callees (Grisu, Dragon, the bignum helpers, the digit renderer,
  `pad_formatted_parts` with width 0), the same rows through
  `<f64 as Display>::fmt` `0x1688740`, five byte-patch controls on the tie rule,
  the SSE loop of `Big32x40::mul_pow2` `0x167de30` with three locally decoded
  register forms, and a Rust test of `format!` against all 166 texts.
- Scope excluded: width, fill and alignment (`pad_formatted_parts` with a
  nonzero width), the shortest formatter `0x167c040`, exponential formats, a
  census of the callers that pass a precision, every binary64 at every precision,
  and any change to `tools/x86_115.py`. No progress gate is requested.

## Why

Quantities reach JSON as `{:.10}` text: the TWAP state fields
([RE-004-node115-twap-state-number-text](../RE-004-node115-twap-state-number-text/README.md))
and the filled-order quantities of RE-010 go through `0x44a61d0`, which formats
through `0x1688740` and `0x167bc20`. The reconstruction writes that text with
`format!("{value:.10}")` in `action-dispatch`, `info-api`, `hl-node` and
`node115-asset-metadata-encoder`.
[RE-005-asset-metadata-encoder-115](../RE-005-asset-metadata-encoder-115/README.md)
lists a universal instruction-level proof of the rounding paths as unknown. This
packet does not close that; it ties the rounding of exact halves to target bytes.
[RE-010-node115-order-cancel-replies](../RE-010-node115-order-cancel-replies/README.md)
already printed the tie 2^-11 as `0.0004882812` through `0x44a61d0`, at
precision 10 only and with no control on the branch. Its bignum packet
[RE-010-node115-quantity-text-bignum](../RE-010-node115-quantity-text-bignum/README.md)
notes that its rows below 1 print `0.0` and so do not show the vector loop's
arithmetic. This packet calls the formatter directly, so any precision from 0 to
0x8000 is reachable, and ties below 1 at precision 300 to 1073 print hundreds of
digits computed through that loop.

## Reproduce

From the repository root on Linux x86-64, with Python 3.12.3 and rustc 1.95.0
(59807616e 2026-04-14). `verify.py` needs only the standard library and
`tools/x86_115.py`, and runs in about 60 s.

```sh
p=research/work-items/RE-004-node115-exact-float-ties
python3 -B "$p/verify.py" > work/exact-float-ties.log && cmp work/exact-float-ties.log "$p/verify.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
CARGO_TARGET_DIR=work/target/node115-assets cargo +1.95.0 test --offline --locked \
  --manifest-path src/node115-assets/Cargo.toml --test exact_float_text
```

`verify.py --write` regenerates `vectors.tsv`. The default mode requires the file
to equal the derived table, checks every row and control, and exits 1 on the
first failure. The ELF is read as data. The node is never executed.

## Evidence

All addresses are linked ELF virtual addresses. FDE ranges are half-open.

| FDE | Bytes | Role (RE-002 label) |
| --- | ---: | --- |
| `0x1688740..0x1688774` | 52 | `<f64 as Display>::fmt` |
| `0x167bc20..0x167c039` | 1,049 | `float_to_decimal_common_exact<f64>` ([source](../RE-002-node115-binary64-exact-format-source/README.md)) |
| `0x1682ee0..0x16832e8` | 1,032 | Grisu `format_exact_opt`, slot `0x64e1e70` |
| `0x1683960..0x16848e3` | 3,971 | Dragon `format_exact`, slot `0x64e1e80` |
| `0x1686300..0x16864a1` | 417 | Grisu `possibly_round` |
| `0x1685bd0..0x1686057` | 1,159 | `mul_pow10` |
| `0x167de30..0x167e026` | 502 | `Big32x40::mul_pow2` |
| `0x1680eb0..0x1681017` | 359 | `digits_to_dec_str`, slot `0x64e1e78` |
| `0x167eed0..0x167f12a` | 602 | `Formatter::pad_formatted_parts` |
| `0x167f130..0x167f3c4` | 660 | `Formatter::write_formatted_parts` |

[RE-002-node115-std-float-link](../RE-002-node115-std-float-link/README.md)
matches these bodies to the rustc 1.95.0 `core` objects. That match fixes the
bytes. This packet observes what the bytes compute.

### Entry and arguments

- `0x1688740` loads the value with `movsd xmm0, [rdi]` and the flags word from
  Formatter `+0x10`. If `test esi, 0x10000000` (`0x168874a`) finds the precision
  flag, it passes `(flags >> 21) & 1` (the `+` flag) in `esi`, the u16 at
  Formatter `+0x16` in `edx`, and tail-jumps to `0x167bc20` (`0x168876f`).
- `0x167bc20` decodes the bits inline. A jump table at `0x46d690` selects NaN
  (`"NaN"` at `0x46e771`, no sign), infinity (`"inf"` at `0x46e774`) and zero
  (`"0."` and `precision` zeros, or `"0"`). For a finite value it computes
  `maxlen = 21 + ((exp < 0 ? -12 : 5) * exp >> 4)`, panics above 1,024
  (`0x167be28`), and sets the limit to `-precision`, or to `0x8000` (i16::MIN)
  when the precision does not fit an i16 (`mov r13d, 0x8000; cmovns r13d, eax`
  at `0x167be52`).
- It calls Grisu through `0x64e1e70` (`0x167be7a`). If Grisu stores None
  (`cmp qword [rbp-0xc0], 0; je 0x167bf16`), it calls Dragon through
  `0x64e1e80` (`0x167bf2e`). If the returned exponent exceeds the limit, it calls
  `digits_to_dec_str` through `0x64e1e78`, else it writes zero text. Then it
  calls `0x167eed0`.
- `verify.py` records `rcx` and `r8w` at the Grisu call of every finite row
  (`maxlen` and `limit` in `vectors.tsv`). Both equal the rule above, with
  `exp` the decode exponent: binary exponent minus 1,076, minus 1,077 when the
  mantissa is exactly 2^52 (`sete` at `0x167bcd8`), and -1,075 for subnormals.

### The tie rule in the Dragon epilogue

After the digit loop, Dragon multiplies the scale at `rbp-0x1b0` by 5
(`lea r13, [rbp-0x1b0]` at `0x16844b9`, `lea rdi, [rdi+rdi*4]` at `0x16844d8`)
and compares the remainder at `rbp-0x108` with it from the top digit down
(`cmp [rbp+rbx-0x10c], ecx` at `0x16845ac`):

| VA | Bytes | Instruction | Effect |
| --- | --- | --- | --- |
| `0x16845a3` | `7429` | `je 0x16845ce` | every digit equal: an exact half |
| `0x16845c4` | `83f901` | `cmp ecx, 1` | greater: `je 0x16845f2`, round up |
| `0x16845ce` | `84c0` | `test al, al` | `al` is 1 iff no digit was generated (`mov al, 1` at `0x1683e4a`, `xor eax, eax` at `0x1684416`) |
| `0x16845d0` | `7408` | `je 0x16845da` | digits exist: test parity |
| `0x16845d2` | `4531c0` | `xor r8d, r8d` | no digit: return without rounding |
| `0x16845e7` | `41f6043f01` | `testb $1, [r15+rdi]` | last generated digit odd? |
| `0x16845ec` | `0f8493000000` | `je 0x1684685` | even: keep; odd: fall into round-up `0x16845f2` |

Inference from the RE-002 source match: this is
`order == Greater || (order == Equal && len > 0 && buf[len - 1] & 1 == 1)`.

### Vectors

`vectors.tsv` lists 166 rows: name, bits, precision, sign mode (`-` Minus, `+`
MinusPlus), `maxlen`, `limit`, path, epilogue decision, vector rounds and text.

| Rows | Values |
| ---: | --- |
| 75 | exact ties: precision 0 (`0.5` to `999.5`, both signs, carries such as `9.5`, `99.5`), precisions 1 to 52 (`0.25`, `0.125`, 2^-11, 3, 5 and 7 * 2^-11, 2^-53), 2^-301 and (2^53-1) * 2^-301 at 300, 2^-1022 at 1021, 2^-1074, 3 * 2^-1074 and the largest subnormal at 1073, five in `+` mode, and 24 seeded random ties `m * 2^-(p+1)` |
| 14 | the bit patterns one ulp either side of six ties, and 2^-1073, 2^-1072 at 1073 |
| 42 | non-ties: `0.05`, `0.15`, `2.675`, `1.005`, `-0.4` at 0, carries (`0.96875` at 1 gives `1.0`), `0.1` at 0 to 100, `1/3`, `1e21`, 2^63, `f64::MAX`, 2^259 + 1 ulp, subnormals at 1074 and 1080, precision 0x7fff and 0x8000 |
| 11 | zero and negative zero at 0 and 5, zero in `+` mode, NaN (both signs, `+` mode), infinities (both signs, `+` mode) |
| 24 | seeded random bit patterns at precision 0 to 39 |

Each run starts at `0x167bc20` with `rdi` a Formatter whose `write_str` slot is
served by a hook that collects the bytes. `memcpy` and `memset` are served
through their GLOB_DAT slots, the three panic slots stop the run, and every
other instruction runs in `tools/x86_115.py`.

## Results

- All 166 texts equal an exact oracle (integer scaling, round half to even).
  The 157 finite rows with precision up to 2000 also equal CPython `'%.*f'`.
  The `0x1688740` entry gives the same text, path and rounds on all 166 rows.
- Every one of the 75 ties gets None from Grisu and takes the Dragon equal branch:
  39 keep an even last digit, 33 round an odd one up, and 3 (`0.5`, `-0.5`,
  `+0.5` at precision 0) generate no digit and print `0`, `-0`, `+0`. Examples:
  2^-11 at 10 gives `0.0004882812`, 3 * 2^-11 gives `0.0014648438`, `2.5` at 0
  gives `2`, `9.5` gives `10`, and 2^-1074 at 1073 ends in `...344726562`
  where round half up gives `...344726563`. No non-tie row reaches the equal branch.
- Round half up, half to odd and half down would change 42, 72 and 33 of the tie
  rows and no other row, so the rows separate the rule.
- Arithmetic remark (inference, checked on the 72 ties with precision 1 or
  more): a binary64 tie at precision p >= 1 is m * 2^-(p+1) with m odd, and
  floor(x * 10^p) = (m * 5^p - 1) / 2 ends in 2 or 7. Ties at p >= 1 round down
  exactly when m = 1 mod 4, and a tie can carry through a 9 only at precision 0.
- Paths: Grisu returns a result on 30 rows, Dragon runs on 125 (equal 75,
  greater 12, less 17, remainder zero inside the loop 21), and 11 special rows
  call neither.

Controls. Each patch runs on 138 rows (every Dragon row and every third other
row). Each patched binary matches its alternative rule on every row:

| Patch | Rule it produces | Rows changed |
| --- | --- | ---: |
| `0x16845ed` `84 -> 85` (`jne`) | ties to odd, no rounding without a digit | 72 |
| `0x16845eb` `01 -> 00` (`testb $0`) | ties toward zero | 33 |
| `0x16845ed` `84 -> 80` (`jo`, never taken) | ties up when a digit exists | 39 |
| `0x16845d0` `74 -> eb` (`jmp`) | the 3 no-digit ties panic in the bounds check; other rows unchanged | 3 |
| `0x16845a4` `29 -> 4d` (equal goes to `0x16845f2`) | ties up, `0.5` at 0 gives `1` | 42 |

The vector loop. 22 rows run the SSE loop of `0x167de30` (222 rounds). 14 of
them lie below 1 and print their digits, e.g. the ties at 300, 1021 and 1073
(2^-301 at 300 prints 210 significant digits).
The shared decoder refuses exactly six instructions there:
`0x167df48` `f30f10cb` and `0x167df4c` `f30f10c2` (`movss xmm, xmm`),
`0x167df6b`, `0x167df73` (`psrld xmm, xmm`), `0x167df6f`, `0x167df7b`
(`pslld xmm, xmm`). `verify.py` decodes those three register forms only after a
refusal: `movss` copies the low dword and keeps the upper 96 bits; `psrld` and
`pslld` shift each dword by the low quadword of the source and clear it above 31.
A row executes one of the six addresses exactly when it has vector rounds.

- With `jb 0x167dfa0` at `0x167df18` replaced by `jmp 0x167dfa0; nop`, the 22
  rows keep their texts with 0 rounds: the scalar loop that the shared decoder
  handles gives the same digits.
- Without the local forms, all 22 stop at `0x167df48`.
- Wrong local semantics change rows: `movss` as a no-op 22, `psrld` as an
  arithmetic shift 20, the two shifts swapped 22.

## Implementation and comparison

`src/node115-assets/tests/exact_float_text.rs` (MIT) reads `vectors.tsv`:

- `format!("{value:.p$}")` (`{value:+.p$}` in `+` mode) on the host rustc 1.95.0
  gives the #115 text on all 166 rows, with 39, 33 and 3 rows in the three
  equal branches and 22 vector-loop rows.
- A round-half-away-from-zero formatter built from the exact digits misses
  exactly 42 rows, all of them `equal-even` or `equal-empty` ties.

No crate source changed: the `{:.10}` quantity texts already use `format!`, and
this test shows that it rounds as `0x167bc20` does on these rows.

## Results and limitations

Change types: non-ui

Test results on base `58d3a2fd1f`: `verify.py` passes (166 rows, 7,302,846
interpreted instructions, 5 of 5 tie controls as predicted, the scalar-path
check, the refusal check and 3 of 3 semantic variants rejected; `verify.log`).
`cargo +1.95.0 test` of `node115-assets` passes, `exact_float_text` 2 of 2.

Limits:

- The rows are a chosen set, not every binary64 at every precision. The claim
  about ties covers the 75 ties run here and the five controls that tie the
  outcome to the bytes of `0x16845a3..0x16845f1`. That every tie reaches that
  branch (Grisu never resolves one) is checked on these rows, not proven.
- Only width 0 is run. `pad_formatted_parts` with a width and the
  `write_char` padding path are not interpreted.
- The `maxlen` panic at `0x167c020` and the clamp of the digit count to `maxlen`
  are read from the bytes, not run.

Next question: which other #115 callers pass a precision to `0x1688740` or reach
`0x167bc20` (templates with the precision flag, or `{:.*}` arguments), and at
which precisions?
