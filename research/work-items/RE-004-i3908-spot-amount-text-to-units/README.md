# RE-004 #3908: a spot amount from wire text to a stored balance, run from #115 bytes

- Component ID: `assets` (issue #3908, remaining-work item "Follow one spot amount through #115")
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation (emulated #115 bytes) plus differential comparison with the Rust stages hl-node links
- Scope included: the three steps of `spotSend`'s amount after the token lookup: text to decimal
  (`0x43099f0`), decimal to token units (`0x421e9d0`), units into the stored `SpotBalance`
  (`0x3bfa910`). Excluded: the token record lookup itself (the digit byte is a parameter here), the
  map lookups inside `0x3bfa910`, the notional scaler `0x434f660`, error payload text, and any byte
  identity or window registration. No gate change.

## Path in #115 (static, ELF VAs)

`spotSend`'s amount helper `0x2c00460` (FDE start, named in
[transfer-handlers](../RE-010-node115-transfer-handlers/README.md)):

| Step | Site | Callee | Observed operands |
| --- | --- | --- | --- |
| text to decimal | `0x2c004e9` | GOT `0x64e4e60` -> `0x43099f0` | rsi/rdx = amount pointer/length from `[rsp+0x1c0]+8/+0x10`; tag `0x1a2` checked at `0x2c004f4` |
| metadata | `0x2c0050c..0x2c00527` | (inline) | token index `r12` bounds-checked against `[r14+0xb8]`, digits = byte `+0x49` of the `0x158`-byte token row at `[r14+0xb0]` |
| decimal to units | `0x2c0053e` | GOT `0x64e6468` -> `0x421e9d0` | `edx = 1` (tolerant mode) at `0x2c00539`, `ecx` = digits |
| stored balance | `0x2c005d7` -> `0x2bfd360`, then `0x2bfe5fc` | `0x3bfa910` | `ecx = 1` (debit) at `0x2bfe5ef`, `r8` = amount |

`0x43099f0` (FDE `0x43099f0..0x4309be6`) calls `Decimal::from_str_exact` through GOT `0x64e95c0`
(`0x5c44210`). Tag 6 at `0x4309a19` is success. Otherwise it frees the error string, parses the
text as `f64` through GOT `0x64e0048` (`0x16876b0`) and converts a finite value with the kernel
`0x5c43c60` (`r8d = r9d = 1` at `0x4309af8`/`0x4309afe`); refusal is tag `0xb0`.

## Method

[emulate.py](emulate.py) runs the target's bytes in the shared interpreter `tools/x86_115.py`; the
captured binary is never executed.

- Stage 1 runs `0x43099f0` and every #115 function it reaches (rust_decimal parse, core `f64`
  parse, the conversion kernel, error drop). Python serves only `memcpy`/`memmove`/`memset`/`bcmp`/
  `memcmp` (GLOB_DAT slots `0x64df508`, `0x64df568`, `0x64df750`, `0x64df9f8`, `0x64dfb50`) and the
  allocator: GOT `0x64df480` -> jemalloc `malloc` `0x6355830` (bump arena) and GOT `0x64df4a0` ->
  `sdallocx` `0x635de30` (no-op). `.bss` is zero-filled. Any other external slot halts.
- Stage 2 feeds each accepted decimal to `0x421e9d0` with the existing runner of
  `tools/decimal_amount_scaler_115.py`, for modes 0 (exact; the named-asset path) and 1 (tolerant;
  `spotSend`) and digits 0, 2, 6, 8, 18.
- Stage 3 runs `0x3bfa910`'s own bytes on every distinct unit amount stage 2 accepted (265), from
  ten starting `(total, hold, entry_ntl)` states, token 0 and 1, credit and debit, price absent or 7.
  Stand-ins: the user hash `0x4717440`, user lookup `0x3ee69c0` (vacant), `0x4717fb0`, `0x3ccabb0`,
  `0x3f16820` (returns the balance record), holder note `0x3c003c0` (counted) and the notional
  scaler `0x434f660` (`q * 3` below 2^62, else nothing). The alert slot `0x64e4ea8` -> `0x4524e40`
  records its Location operand; `0x64df830` -> `0x1680c10` (`Option::unwrap_failed`) records a panic.

Corpus: 95 distinct directed texts (signs, empty, whitespace, underscores, scales 0..30, the 96-bit edge,
exponents, subnormals, infinities, NaN, the `0.001` tolerance edges) plus 160 seeded random
decimals; 251 distinct texts.

## Results

| Stage | #115 function | Rows | Outcome mix | Rust stage compared | Agreement |
| --- | --- | ---: | --- | --- | --- |
| text -> decimal | `0x43099f0` | 251 texts | 227 accepted, 24 refused (`0xb0`) | `action_dispatch::selection::HandlerContext::decimal` | 251/251 |
| decimal -> units | `0x421e9d0` | 2,270 | 772 ok, 1,498 refused (`0xac`), 44 tolerant touches | `l1_shared::decimal_scaler::scale_decimal_to_u64` | 2,270/2,270 (value and lazy-global touch) |
| units -> balance | `0x3bfa910` | 21,176 | 3,116 debit panics, 4,316 qtys alerts | `clearinghouse::spot_clearinghouse::SpotBalance::apply_delta` | 21,176/21,176 (total, hold, entry_ntl, both alerts, panic as `InsufficientBalance`) |

Findings from the emulated bytes:

- `0x43099f0` is `from_str_exact`, else `str::parse::<f64>` and `Decimal::from_f64` (excess bits
  removed). That source form agrees on all 251 texts. Dropping the fallback differs on 64 texts,
  the lenient `str::parse::<Decimal>` on 64 and `from_f64_retain` on 34
  (`source_form_agrees_and_simplifications_disagree`).
- Exponent text is accepted only through the float path: `1e3` -> 1000, `1.5e-7` -> scale 8, 15.
  `1_000` and `1__0` are accepted (underscores after a digit are skipped) but `_1` is refused;
  `.5` and `5.` are accepted; `.`, the empty text, leading or trailing spaces, `inf`, `NaN`, `0x10`
  and `1,0` are refused with `0xb0`.
- `79228162514264337593543950336` (2^96) leaves the exact parser and comes back as `2^96 - 6`
  (words `0, 0xffffffff, 0xfffffffa, 0xffffffff`); 30 integer digits are refused.
- `-0` parses exactly to a positive zero (flags 0), but `-1e-310` goes through the float path and
  keeps the sign: flags `0x80000000`, zero coefficient.
- With two digits in tolerant mode, `1.230009` gives 123 and touches the lazy global; `1.23001` is
  refused. `2.0005` at zero digits gives 2; `2.0015` is refused.
- In `0x3bfa910`, a debit above `total` reaches `Option::unwrap_failed` (no alert first); a hold
  underflow alerts with Location `0x6487478` and stores 0; a credit overflow alerts with Location
  `0x6487460` and stores `u64::MAX`; a credit always notes the holder once, a debit never.

Controls. `emulate.py --self-test` patches nine target bytes in memory; each changes the emitted
rows: `0x4309a1b` tag 6 -> 7, `0x4309a52` float error byte, `0x4309aec` `setns` -> `sets`,
`0x4309ac2` exponent bias, `0x4309b00` kernel round flag, `0x3bfac02` credit `cmovae` -> `cmovb`,
`0x3bfaa17` hold `jae` -> `jb`, `0x3bfaab5` the `0x28f5c28f5c28f5c` limit, `0x3bfab93` first-credit
`cmovne` -> `cmove`. An earlier control on the subnormal bias (`0x4309ae2`) was not detected: every
subnormal rounds to zero either way, so it was replaced and the subnormal texts were kept.

## Reproduce

```sh
P=research/work-items/RE-004-i3908-spot-amount-text-to-units
python3 $P/emulate.py --self-test
CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked \
  --manifest-path src/action-dispatch/Cargo.toml --test spot_amount_text_115
python3 -m unittest tests.test_assets_spot_amount_text_to_units_115 -v
(cd $P && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) holds the outputs. Python 3.12.3 (standard library and the repository's
own decoders), rustc 1.95.0, `--offline --locked`.

## Limits and next step

The token row lookup is not emulated: digits are a parameter, so the bounds panic at `0x2c007c2`
and the row layout are not checked here. Stage 3's map lookups and notional scaler are stand-ins,
so the stored balance is checked for one record, not for the user and token maps. The output side
(balance back to wire text) is not covered. The comparison targets the crates hl-node links for
these stages (`action-dispatch`, `l1-shared`, `clearinghouse`); `src/node115-assets` has no text
parser for spot amounts. Next: emulate `0x2c00460` itself with a token table, so the digit byte,
the bounds panic and the request handed to `0x2bfd360` come from the target too.
