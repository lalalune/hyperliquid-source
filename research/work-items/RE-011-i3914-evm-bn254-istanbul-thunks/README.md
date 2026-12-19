# RE-011 · HyperEVM bn254 Istanbul closures (0x46e7fe0, 0x46e8790, 0x46e87a0)

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component: `evm` (found during the l1-shared lead review for #3914; the three functions were in the l1-shared
part list only by address proximity). Static analysis only.

## Result

Three complete FDEs (48 bytes) match a rustc 1.95.0 rebuild outside one masked GOTPCREL field each:
36 of 48 bytes are raw-equal and the other 12 are the three relocation fields. The masked fields are not filled
from the target.

| Start | Bytes | Precompile | Closure |
| --- | --- | --- | --- |
| `0x46e8790` | 14 | 0x06 | `\|i, g\| bn254::run_add(i, ISTANBUL_ADD_GAS_COST, g)` |
| `0x46e7fe0` | 14 | 0x07 | `\|i, g\| bn254::run_mul(i, ISTANBUL_MUL_GAS_COST, g)` |
| `0x46e87a0` | 20 | 0x08 | `\|i, g\| bn254::run_pair(i, ISTANBUL_PAIR_PER_POINT, ISTANBUL_PAIR_BASE, g)` |

## Observations

- Each target body is `mov r8,rcx` (or `mov r9,rcx`), the Istanbul gas constants (150, 6000, 34000 and 45000)
  and `jmp [rip+GOT]`. The GOT slots 0x64eaec8, 0x64eaec0 and 0x64eaed0 are `R_X86_64_RELATIVE` words for
  0x5c15e20, 0x5c16080 and 0x5c162b0, which are registered as revm-precompile 36.0.3 `run_add`, `run_mul` and
  `run_pair` (`node115-thinlto-*`). `verify.py` checks this and the callee symbol of the compiled relocation.
- The evm selector `0x46a0eb0` (registered, RE-011-node115-evm-scaled-precompile-selector-identity) returns
  `record + 0x18` from a 40-byte table at 0x6492f30. The `R_X86_64_RELATIVE` words at 0x6492f98, 0x6492fc0 and
  0x6492fe8 (records for 0x06, 0x07 and 0x08) point at these three functions. The other records point straight
  at revm functions.
- revm-precompile 36.0.3 own `istanbul_add`, `istanbul_mul` and `istanbul_pair` take an extra `reservoir`
  argument and are separate, already registered functions (0x5c09750, 0x5c15ba0, 0x5c15ce0). These three
  functions take no reservoir, so they are the closures coerced to `PrecompileEthFn`.

## Inference

The table, its selector and these closures are HyperEVM code (component `evm`), not l1-shared and not
revm-precompile. The exact source spelling is unknown; `lib.rs` uses the revm constants by name, and any
non-capturing closure of this form compiles to the same `FnOnce::call_once` shim.

## Reproduce

```sh
python3 research/work-items/RE-011-i3914-evm-bn254-istanbul-thunks/verify.py
python3 tools/run_tests.py --only tests/test_evm_i3914_bn254_istanbul_thunks_115.py
(cd research/work-items/RE-011-i3914-evm-bn254-istanbul-thunks && sha256sum -c MANIFEST.sha256)
```

`verify.py` copies `Cargo.toml`, `Cargo.lock` and `lib.rs` to a temporary directory and runs
`cargo +1.95.0 rustc --offline --locked --release --lib -- --emit=obj -C codegen-units=1` (revm-precompile
=36.0.3 with default features off, from the local crate cache). It requires one complete target FDE per window,
equal length, equality outside the GOTPCREL field, the GOT and table checks above, and rejection of 9 negative
controls (one-bit flip, one-byte start shift, altered gas immediate, per window). `--register` writes
`research/byte-windows/evm-bn254-istanbul-thunks.json` and the evidence pins. `offline.log` holds the
commands and output behind every number here.

Not covered: the rest of the evm precompile table, and the gate for `evm`. No gate changes.
