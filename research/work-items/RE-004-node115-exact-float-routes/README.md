# RE-004: Which #115 routes reach the exact float formatter `0x167bc20`, and at which precisions?

- Component ID: RE-004 `assets`, fixed-point quantities
  ([#3908](https://github.com/lalalune/hyperliquid-source/issues/3908)).
- Target release and full SHA-256: Linux x86-64 node #115,
  `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: based on `9fcbf4d04a`. No reference source
  was used. `verify.py` is new MIT code. It imports the interpreter, oracle and
  Dragon byte controls of
  [RE-004-node115-exact-float-ties](../RE-004-node115-exact-float-ties/README.md)
  (`verify.py` there).
- Claim status: observation for every reference, slot, template byte and
  instruction in `routes.tsv`, for the 80 interpreted texts in `vectors.tsv` and
  for the three controls. Inference, marked where used: the names of the eight
  entry functions, and the premise that in #115 only a fmt template gives a
  `Formatter` a precision.
- Scope included: every `.text` reference to `0x167bc20`, to its Grisu and
  Dragon exact slots and to the eight functions that transfer to it (rel32
  call/jmp/jcc and RIP-relative operands, each confirmed by the shared decoder at
  its start), every RELATIVE slot that holds one of them, every lea target and
  RELATIVE target in `.rodata` parsed as a 1.95 fmt template, and the two helpers
  whose templates carry a precision, `0x1506710` and `0x44a61d0`, interpreted from
  their entries.
- Scope excluded: the shortest formatter `0x167c040` that every precision-free
  route takes, the runtime of the two bandwidth log functions, widths, C and C++
  formatting (RocksDB), and any change to `tools/x86_115.py` or to a crate. No
  progress gate is requested.

## Why

The ties packet showed that `0x167bc20` rounds exact halves to even at the
Dragon epilogue (parity test `0x16845e7`). Its open question was which #115
callers reach it with a precision, and at which precisions. A text depends on
that rule only along such a route. This packet answers the question for the
whole binary and runs both quantity helpers on that route.

## Reproduce

```sh
python3 research/work-items/RE-004-node115-exact-float-routes/verify.py          # check, about 10 s
python3 research/work-items/RE-004-node115-exact-float-routes/verify.py --write  # regenerate the two tables
(cd research/work-items/RE-004-node115-exact-float-routes && sha256sum -c MANIFEST.sha256)
```

`verify.py` needs the LFS target. It never executes it. `verify.log` is its
stdout in check mode. Timings go to stderr.

## Results

### The four precision placeholders

| Template | Text | Site (FDE) | Argument | Precision | Reconstruction models |
| --- | --- | --- | --- | --- | --- |
| `0x459898` | `{0:.10}` | lea `0x44a61f6` (`0x44a61d0`) | `0x1688740` from slot `0x64e0a78` (load `0x44a61ea`) | 10 | `action-dispatch` `reply::quantity_text`, `info-api` `wire_amount`, `hl-node` `l4_snapshot::decimal` and `spot_state::decimal`, `node115-position-integer` `amount`, `node115-asset-metadata-encoder` `fee_text` |
| `0x458ca8` | `{0:.1$}` | lea `0x1506746` (`0x1506710`) | same (load `0x150672a`); argument 1 is `Count` 8 (`0x1506736`, `0x150673f`) | 8 | `action-dispatch` `trailing_stop::wire_size` |
| `0x61c5b8` | `current bandwidth = {0:.1}B/s` | lea `0x2e66ac8` (`0x2e65fc0`) | same (load `0x2e66ab9`) | 1 | none (log line) |
| `0x620fd5` | `current bandwidth = {0:.1}B/s` | lea `0x2e83b78` (`0x2e83070`) | same (load `0x2e83b69`) | 1 | none (log line) |

Each template has one lea site and no RELATIVE reference. At each site the
Display pointer is loaded and stored once before the lea. At `0x1506710`, the
second argument is a `Count` (null value word at `+0x38`, `u16` 8 at `+0x40`).

### Static census (`routes.tsv`, 69 rows)

1. Exact digit generation has one caller. Grisu `format_exact_opt` `0x1682ee0`
   and Dragon `format_exact` `0x1683960` are each held by one RELATIVE slot
   (`0x64e1e70`, `0x64e1e80`). They are called only at `0x167be7a` and
   `0x167bf2e`, both inside `0x167bc20`, and nothing references them directly.
   So #115 has no second exact decimal formatter (no `f32` copy) and no
   exponential exact formatter (`{:.Ne}`).
2. `0x167bc20` has 11 transfers (rel32 call or jmp) in 8 functions. No slot or
   lea holds it. Before each transfer `edx` receives the Formatter's precision.
   At 8 transfers it is the `u16` at `+0x16`. At 3 it is the options qword at
   `+0x10` shifted right by 48, in the alternate-mode (PadAdapter) branch of the
   Debug copies. Each function tests flag `0x10000000` (precision set).
3. The eight functions (names inferred):

   | FDE | Name | Evidence for the name |
   | --- | --- | --- |
   | `0x1688740` | `<f64 as Display>::fmt` | RE-002 match, ties packet |
   | `0x1688450` | `<f64 as Debug>::fmt` | compares `abs(v)` with 1e16 (`0x459298`) and 1e-4 (`0x459b50`) |
   | `0x24a7ad0`, `0x46dc810` | `<&f64 as Debug>::fmt` | the same body after one more dereference |
   | `0x46dd7b0` | `<&f64 as Display>::fmt` | the Display body after one more dereference |
   | `0x15ea310`, `0x46dd3a0`, `0x5615f60` | derived `Debug` of a `Duration(f64)` newtype | 575 bytes each, first write `Duration` (`0x458ea8`) and `(` |

4. They are referenced by 7 RELATIVE slots and 13 direct call or lea operands.
   The Display slot `0x64e0a78` is read by 33 `mov`s in 23 functions and the
   Debug slot `0x64e0050` by one (`0x44d89c6`). The 5 other slots are the `fmt`
   entries of size-8 vtables, which code references 6 times.
5. Templates: 49,628 candidate addresses (43,583 lea targets and 8,768 RELATIVE
   targets in `.rodata`) parse as 1,322 templates. The parser accepts only valid
   UTF-8 pieces, placeholder bytes of at least `0xc0`, a fill character that is a
   Unicode scalar, the precision flag (bit 28) wherever a precision is present,
   and argument indices below 256. Three known plain templates (`0x43b857`,
   `0x436755`, `0x4481b6`) render as expected. Exactly 4 templates carry a
   precision, those in the table above.

The encoding (placeholder byte `0b11xxxxxx`; flags, width, precision and index
fields selected by bits 0 to 3; bits 4 and 5 make width or precision indirect) is
the one documented in `core/src/fmt/mod.rs` of the 1.100.1 `rust-src`. The 1.95.0
toolchain has no `rust-src`. The four precision templates and the plain ones above
agree with it.

Inference: only a template sets the precision of a `Formatter` in #115. Stable
1.95 has no other public way to do it. The Debug builders and PadAdapter copy the
options they are given. Under that premise, all other routes into `0x167bc20`
run with a precision-free Formatter and take the shortest path `0x167c040`. These
are the other 29 Display argument loads, the Debug slot, the vtables and the
direct callers. The exact-mode tie rule therefore reaches #115 text only through
`0x44a61d0` (10 digits), `0x1506710` (8 digits) and the two bandwidth log lines
(1 digit).

### The two helpers, run from their entries (`vectors.tsv`, 80 rows)

`0x1506710` and `0x44a61d0` take an out `String` in `rdi` and the value in
`xmm0`. They were interpreted with all their callees: `format_inner` through slot
`0x64df6e8`, `core::fmt::write`, the `String` writer, `0x1688740` and `0x167bc20`
with Grisu, Dragon and the vector loop. Only malloc, realloc and sdallocx, through
a bump allocator, and memcpy, memmove and memset are hooks. Each run must return
`rdi` and leave the result `String` as the only live block.

- All 80 texts (40 per helper) equal the half-even oracle followed by each
  helper's trimming. `0x1506710`: drop final `0` bytes, then one final `.`, then
  `-0` becomes `0`. `0x44a61d0`: drop final `0` bytes while the text does not end
  in `.0`, then `-0.0` becomes `0.0`.
- 44 rows are ties: odd multiples of 2^-9 (wire) or 2^-11 (qty), with integer
  parts up to 2^30 and negative signs. All 44 reach the Dragon equal branch. 22
  round down there (last digit even) and 22 round up. Half-up rounding would
  change the 22 that round down, for example 2^-9 to `0.00195312` (not
  `0.00195313`) and 2^-11 to `0.0004882812`.
- Values that round to zero lose their sign: -1e-9, -4e-9, -1e-11, -0.0 and
  -2^-1074 give `0` from `0x1506710`. From `0x44a61d0`, -1e-11, -0.0 and -2^-1074
  give `0.0`. In `0x44a61d0`, -1e-9 stays `-0.000000001`.
- The largest finite value prints all 309 integer digits from both helpers.
  NaN and the infinities print as `NaN`, `inf` and `-inf`.
- 647,821 interpreted instructions; 89 malloc, 76 realloc and 9 sdallocx calls.

| Control | Bytes | Predicted rule | Rows changed |
| --- | --- | --- | --- |
| parity inverted | `0x16845ed`: `85` (`je` to `jne`) | ties to odd | 44 of 80 |
| equal as greater | `0x16845a4`: `4d` (equal branch to round-up) | ties away from zero | 22 of 80 |
| Count 9 | `0x1506744`: `09` (imm16 of the `Count` store) | `0x1506710` at 9 digits | 25 of 80 |

In every control, every row equals the predicted rule. The first two show that
both helpers' tie rounding is the parity test of the ties packet. The third shows
that `0x1506710`'s digit count is the `Count` argument, not the template.

## Reconstruction

The models listed in the first table use `format!("{value:.10}")` or
`format!("{value:.precision$}", precision = 8)` with the same trimming. These are
the template shapes found here. This packet runs none of those crates.
`quantity_text` already has a target-bound test in RE-010
(`src/action-dispatch/tests/quantity_text_bignum.rs`). No crate code was changed.

## Limits

- The premise that only templates set a precision is not proven from bytes. A
  Formatter built with an explicit precision by other code would be missed.
- Candidate templates are lea targets and RELATIVE targets. A template reached
  only through a computed address would be missed.
- References are confirmed by decoding at the reference, not by a CFG of each
  function. The `test` of flag `0x10000000` is matched by bytes.
- The bandwidth functions `0x2e65fc0` and `0x2e83070` were not run.
- The 80 rows are chosen, not exhaustive. The ties packet lists its own limits.
- Next: interpret the shortest formatter `0x167c040` from its entry. The
  precision-free routes take it, among them the vault and order error texts that
  `action-wire` renders with `f64::to_string`. Alternatively, trace map B's
  iterator `0x23792e0` for the TWAP states.
