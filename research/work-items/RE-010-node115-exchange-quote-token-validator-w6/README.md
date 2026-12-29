# RE-010 Node #115: Exchange Quote-Token Validator Twins (`0x2c52d30`, `0x55c3680`, `0x55c3ea0`)

Clean-room Rust (`rustc 1.95.0`, edition 2021, `#![forbid(unsafe_code)]`, zero external crates,
zero extra LLVM context-compensation flags) reconstruction of three unregistered node `#115`
monomorphizations of `Exchange<A>::validate_quote_token` from
`research/work-items/RE-010-node115-exchange-binary-inventory/bar.json` (tracking issue `#3919`),
compared offline against read-only `artifacts/node/115/hl-node`
(SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
The captured binary is never executed.

## Scope & Results (Before -> After)

| Role | #115 FDE Interval | Bytes | Before | After Non-Reloc Match | Relocations | `.eh_frame` Unwind | LSDA |
| --- | --- | ---: | --- | ---: | ---: | --- | --- |
| `quote-token-validator-noop-a` (`Exchange<NoopAux>`) | `0x2c52d30..0x2c53543` | 2,067 | Unregistered (`0 / 2,067`) | `1,895 / 1,895` (`0` fixed diffs) | `43 / 43` (`172 B`, all verified) | `equal` (`diffs=[]`) | `73 / 73 B` exact (`76 B` section exact) |
| `quote-token-validator-noop-b` (`Exchange<NoopAux>`) | `0x55c3680..0x55c3e93` | 2,067 | Unregistered (`0 / 2,067`) | `1,895 / 1,895` (`0` fixed diffs) | `43 / 43` (`172 B`, all verified) | `equal` (`diffs=[]`) | `73 / 73 B` exact (`76 B` section exact) |
| `quote-token-validator-live` (`Exchange<LiveAux>`) | `0x55c3ea0..0x55c46b3` | 2,067 | Unregistered (`0 / 2,067`) | `1,895 / 1,895` (`0` fixed diffs) | `43 / 43` (`172 B`, all verified) | `equal` (`diffs=[]`) | `73 / 73 B` exact (`76 B` section exact) |
| **Total** | **3 complete FDEs** | **6,201** | **`0 / 6,201`** | **`5,685 / 5,685` (`100.00%`)** | **`129 / 129` (`516 B`)** | **3 / 3 `equal`** | **3 / 3 exact** |

## Component & Ownership Notes

- All three intervals are listed in `RE-010-node115-exchange-binary-inventory/bar.json` (`1,412`
  listed exchange functions, previously under `unwind_not_equal["no verdict"]`), and all three are
  registered under `"component": "exchange"`.
- `0x2c52d30` and `0x55c3680` are the zero-sized `NoopAux` instantiations (`flag_b9a` at `+0xb9a`,
  `spot_books` at `+0x3ad8`, `field_4038` at `+0x4038`); `0x55c3ea0` is the `0xb70`-byte `LiveAux`
  instantiation (`flag_b9a` at `+0x170a`, `spot_books` at `+0x4648`, `field_4038` at `+0x4ba8`).
- All `129` unlinked RELA slots in `bodies.bin` are `00000000`, and every resolved `#115`
  destination (`.text` FDEs, `.got` `.rela.dyn` entries, `.plt` `_Unwind_Resume`, `.rodata` error
  messages and IEEE-754/SSE constants `-1.0`, `0.2`, `-0.2`, `u64->f64` mask/bias, and all `.data.rel.ro`
  panic `Location` records in `l1/src/spot_meta.rs:119:33`, `l1/src/spot_meta.rs:590:25`, and
  `l1/src/books.rs:14:16`) is verified by `verify.py`.

## Build Recipe

```sh
(cd research/work-items/RE-010-node115-exchange-quote-token-validator-w6/harness && \
  CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=2 \
  CARGO_TARGET_DIR="$(mktemp -d)" OBJECTS="$(mktemp -d)" \
  RUSTFLAGS="-Clinker=$PWD/collect-objects.sh" \
  cargo +1.95.0 build --release --offline --locked -j 2 --target x86_64-unknown-linux-gnu)
```

- Standard workspace profile (`opt-level = 3`, `overflow-checks = true`, `lto = "thin"`,
  `codegen-units = 16`), with no `-import-instr-limit` or other LLVM context-compensation flags.
- Two independent clean offline builds (`CARGO_INCREMENTAL=0`) produce `36 / 36` byte-identical
  `.rcgu.o` objects and reproduce `bodies.bin` and `census.json` byte-for-byte.

## Verification

```sh
(cd research/work-items/RE-010-node115-exchange-quote-token-validator-w6 && sha256sum -c MANIFEST.sha256)
.venv/bin/python3 -B research/work-items/RE-010-node115-exchange-quote-token-validator-w6/verify.py --rebuild --self-test
.venv/bin/python3 -B -m unittest -v tests/test_exchange_validators_w6_115.py
```

## Limits & Gate Status

- Only the three listed FDEs (`6,201 B` total) are claimed; callee stubs (`mark_px`, `px_divisor`,
  `register_quote_token`, `pair_spot`, `usdc_spot`, `lookup`, `compute_entry`, `check_deployer`,
  `f64_to_px16`, `check_staking_req`, `book_bbo_inner`, `get_native_px`, `register_spot_pair`,
  `filter_err_152`) and stand-in layout padding are harness scaffolding, not whole-module or
  whole-node equivalence.
- `research/progress.json` is unchanged. **No gate change.**
