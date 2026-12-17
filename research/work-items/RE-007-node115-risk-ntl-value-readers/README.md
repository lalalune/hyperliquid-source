# RE-007: do the node #115 clearinghouse notional value readers rebuild from independent Rust?

- Component ID: `risk` (task RE-007, acceptance issue #3916)
- Target release and full SHA-256: Linux x86-64 `hl-node` #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: none; no upstream source was used
- Claim status: observation (bytes, offsets, constants, call targets);
  inference (names, meaning of `mode` and `option`)
- Scope included: complete FDEs `0x4479470..0x4479585` (277 B),
  `0x446bdd0..0x446bf59` (393 B) and `0x447c3b0..0x447c612` (610 B)
- Scope excluded: the summary routine behind GOT slot `0x64e6d20`, the
  predicate behind `0x64e5ae8`, both map lookups, all callers

## Reproduce

Linux x86-64, repository root, no network. The captured node is never run.

```
python3 research/work-items/RE-007-node115-risk-ntl-value-readers/verify.py
python3 research/work-items/RE-007-node115-risk-ntl-value-readers/verify.py --rebuild --report
python3 -m pytest -q tests/test_risk_ntl_value_readers_115.py
```

`--rebuild` needs `rustc 1.95.0 (59807616e 2026-04-14)` and a system linker.
The recipe (`records.json` `flags`) links the `bin` with rustc's default
crate-local ThinLTO over 16 codegen units and reads the post-ThinLTO objects
back with `-C save-temps`. The linked reference program is not executed.
`comparison.txt` is the saved output of the second command.

## Evidence

Addresses are virtual addresses in `.text`; each window is the complete
`.eh_frame` FDE at its start address.

Shared steps, observed in all three functions:

1. `state = 0x4716be0(self + 0x60, user)`, falling back to the 120-byte
   `LazyLock` static `0x64fda80` (`Once` at `0x64fdaf8`).
2. A call through GOT slot `0x64e6d20` with
   `(out, state, 0, mode: u8, option: u8, self + 0x148, self)`; `out` is 32
   bytes. Word 0 is used as a signed value and word 1 as an unsigned one.
3. Word 1 is converted with a checked `u64 -> i64` conversion (panic
   `Location` `0x6476588`, `l1/src/qtys/mod.rs:847`).
4. `word0 - word1` as signed 64-bit. On overflow the reporter behind GOT slot
   `0x64e4ea8` is called with `(0, Location 0x64765a0)`
   (`l1/src/qtys/impl_ntl.rs:70`) and the saturated difference is used.

Per function:

- `0x4479470 (self, user, mode, option)` returns the step-4 value.
- `0x446bdd0 (self, user)` uses `mode = 4` and `option = self[0x509]`. It
  then reads an amount: 0 if `0x64e5ae8(user)` is true or
  `0x47171f0(self + 0xa8, user)` finds nothing, else the entry's unsigned
  word at `+0x48`. Result: `max(net, 0) - amount`, saturating at 0.
- `0x447c3b0 (self, user, mode, option)` returns `(value, flag)` in
  `rax:dl`. `flag` is `state[+0x20] != 0`. When `mode == 4` the same amount
  is converted to `i64` (second panic `Location` `0x6493638`), multiplied by
  the `f64` constant `1.01` (`0x4590b8`), replaced by 0 if not finite, capped
  at `2^63`, truncated and floored at 0; `value = net - that`. Otherwise
  `value = net`. The subtraction uses a second `Location` (`0x648ba50`).

Attribution to `risk`: the fallback static `0x64fda80` is also used by
`0x447fe90`, which carries `l1/src/clearinghouse/clearinghouse.rs:1224`.

## Implementation and comparison

Rust: `src/node115-risk-ntl-value-readers/main.rs`, no dependencies,
`#![forbid(unsafe_code)]`.

| Window | Bytes | Raw-equal | Relocation fields | Other differences |
|---|---:|---:|---:|---:|
| `0x4479470` `user_net_ntl` | 277 | 218 | 15 | 0 |
| `0x446bdd0` `user_free_ntl` | 393 | 326 | 18 | 0 |
| `0x447c3b0` `user_net_less_reserve` | 610 | 495 | 30 | 0 |

Every differing byte is in a PC32, PLT32 or GOTPCREL field, and each built
symbol resolves to one node #115 address across all sites. Nine negative
controls are rejected.

Why the thin-local recipe: `0x447c3b0` refers to second copies of the unwrap
message (`0x7db94c`), a `Debug` vtable (`0x6493768`) and two `Location`
objects. A single codegen unit merges such constants, so the one-object build
matched the code bytes but pointed two target addresses at one symbol
(rejected by `verify.py`). Placing the second conversion and subtraction in
their own module (`reserve`) lets ThinLTO import them with private constant
copies, which reproduces the target's reference pattern.

Negative results kept: `f.min(i64::MAX as f64)` emits `minsd` (603 B);
computing the saturated difference before the report call swaps two
instructions; `overflowing_sub` forms give 279 and 369 B.

## Results and limitations

`records.json` `summary`: 3 of 3 windows relocation-qualified, 0 raw-equal,
1280 target bytes, 1039 raw-equal bytes, 0 non-relocation differences.

- The summary routine, the predicate and both lookups are placeholders; what
  `mode` 4 and the option byte select is not established.
- The decimal scale of `Ntl` and the meaning of the entry amount at `+0x48`
  are not established. "Reserve" in the function name is an inferred label.
- The module split is a stand-in for the original crate layout, which is not
  recovered.
- No gate is requested. `identity` for `risk` stays open.

Next question: what is the routine behind GOT slot `0x64e6d20` (its other
small callers are `0x3beb700` and `0x2c69040`)?
