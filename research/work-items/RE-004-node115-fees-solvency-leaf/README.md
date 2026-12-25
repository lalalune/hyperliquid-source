# Fee solvency check: the serial leaf of the parallel search (0x3876290)

- Component: fees; dependencies: none. Issues: #3913.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `d8361ebca5`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (2,274 bytes, 2,039 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x3876290` | 2,274 | main-u8 | `second pass of the fee solvency check: FilterMapFolder::consume of the rayon find_first search with the per-(scale, notional) fee check inlined` |

Builds: `main-u8` is `harness/Cargo.toml`, 8 units.

The function is `FilterMapFolder::consume` of rayon 1.10.0 for `find_first(|_| true)` over six scales and the notionals 1 to 10,000,000; the check of one pair is inlined into it. The split adapter 0x3ebfdb0 (RE-004-node115-agy-fees-solvency-rayon-helper) calls it, and the caller 0x36a58d0 (RE-004-node115-solvency-byte-match) builds the environment.

Observed in the node code. The closure environment holds six references in the order of first use: min cross rate, max staking discount, max keep, inputs, min add rate, max cross rate (the names `args`, `max_keep`, `discounted_fee`, `max_fee`, `ntli`, `scale` are in the format templates at 0x44dbbc, 0x437d9b, 0x444e35; the others are inferred). For a pair (scale, n), with `n` converted to `i64` (panic location l1/src/qtys/mod.rs:847:1) and every float product turned into an integer by the finite clamp:

1. `discounted_fee = min_cross * (1 - max_staking_discount) * scale * n`, `kept = max_keep * discounted_fee`; `kept < 0` gives failure 0 with the text "invalid fees" and max_keep, discounted_fee.
2. `add = min_add * scale * n`; `discounted_fee - kept + add < 0` gives failure 1 "invalid fees" with ntli, scale. The two operations report overflow through 0x4524e40 (l1/src/qtys/impl_ntl.rs:16:1) and saturate.
3. `max_fee = scale * max_cross * n`, `kept = max_keep * max_fee`; `kept < 0` gives failure 0 with max_keep, max_fee.
4. `kept + max(max_fee, 0) + |add| >= n` (unsigned, reported at impl_ntl.rs:6:1) gives failure 1 "invalid fee rounding" with ntli, scale; otherwise nothing.

What decided the match:

- The signed amounts are a newtype with small methods. With plain `i64` values MIR value numbering removes the storage markers of `max_fee`, and the four stores of the failure tag are merged into one; the node merges only the two that lie after `max_fee`.
- The reported addition falls back to `(a as i128 + b as i128).clamp(MIN, MAX)`. `saturating_add` computes the sum a second time; the node reuses the sum of the checked addition. A second spelling (a comparison of the wrapped with the saturated sum) also gave equal bytes, so the source form is inferred, not proven.

Build devices: 8 codegen units, the stand-in crate `qtys` for the float clamp, the overflow report and the bounded formatter, and `#[inline(never)]` on the report, the formatters and the outer function. Function and variant names are descriptive. `Inputs` is a stand-in: only a reference to it passes through this code.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 10 referenced symbols: 7 equal body; 1 static or table; 1 different body; 1 not compiled by this harness. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `qtys::overflow_event` | `0x4524e40` | foundation overflow_event::overflow_event (RE-001-node115-overflow-event-identit (RE-001-node115-overflow-event-identity) | different body: 80 bytes built, 369 in the node |

Panic locations in first-party files: the node names `l1/src/qtys/impl_ntl.rs:16:1`, `l1/src/qtys/impl_ntl.rs:6:1`, `l1/src/qtys/mod.rs:847:1`; the harness has its own file and line there.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-004-node115-fees-solvency-leaf/harness/Cargo.toml
python3 -B research/work-items/RE-004-node115-fees-solvency-leaf/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
