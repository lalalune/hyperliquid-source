# RE-007 · Node #115 dex-registry generic register path (`0x2c36770`, `0x557d820`, `0x557d9f0`, 3 x 455 B)

- **Issue / component**: 3920, `dex-registry` (`Location` `l1/src/dex_registry/clearinghouses.rs:11:29`, VA `0x648b990`).
- **Target**: `artifacts/node/115/hl-node`, 105,896,032 B, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Coordinates**: ELF64 virtual addresses; FDE extents from `make fde-index` (`work/index/node-115-fde.tsv`).
- **Toolchain**: `rustc 1.95.0 (59807616e 2026-04-14)`, `--edition=2021 -C opt-level=3 -C overflow-checks=yes -C relocation-model=pie -C codegen-units=1`; `ext.rs` as an `rlib`, `main.rs` as `--crate-type=bin --emit=obj` with `-C symbol-mangling-version=v0` (symbol names only, so the two monomorphs can be told apart). No crates.io dependencies, no byte transplantation.

## Bounded question

Can independently written Rust reproduce the two unmatched closure-denominator FDEs `0x2c36770..0x2c36937`, `0x557d820..0x557d9e7` and `0x557d9f0..0x557dbb7` (455 B each) listed in `RE-007-node115-dex-registry-closure`?

## Result

| Window | Bytes | Raw-equal | Relocation bytes | Non-relocation diffs |
| --- | ---: | ---: | ---: | ---: |
| `0x2c36770..0x2c36937` | 455 | 415 | 40 (10 slots) | 0 |
| `0x557d820..0x557d9e7` | 455 | 421 | 40 (10 slots) | 0 |
| `0x557d9f0..0x557dbb7` | 455 | 421 | 40 (10 slots) | 0 |

All three windows are relocation-qualified from one generic function, `dexreg_register<S: Host>`, monomorphized for two state types. `0x557d9f0` is a second copy of the `+0x7c0` monomorph (same compiled body as `0x2c36770`), emitted in another codegen unit next to `0x557d820`; it differs from `0x2c36770` only in relocation targets (submit callee `0x557ac40`). The third window was added in a follow-up; the first two were already registered. The two target bodies differ only in the clearinghouse Vec offsets (`+0x7c8`/`+0x7d0` vs `+0x1338`/`+0x1340`) and in relocation targets (submit callee `0x2c343b0` vs `0x55788e0`). Masked slots: drop glue `0x44e0810` (x2), GOT callee `0x64e7b78`, the submit callee, the message string `0x7d3212`, Debug vtable `0x648c5f8`, `Location` `0x648b990`, GOT `unwrap_failed` `0x64df6a0`, GOT `0x64df4c0` and `_Unwind_Resume@plt`. Masked bytes are not proven equal; `offline.log` lists each target.

## Observations (binary)

1. `pdi` (`rcx`) is bounds-checked against the state clearinghouse Vec (stride `0x510`). The error `0x156` is built eagerly and dropped on the hot path and passed to `unwrap_failed` on the cold path (`ok_or(..).unwrap()`).
2. `name` (`r9`, a `&String`): `len >= 101` jumps to an out-of-line block that returns error `0x158` holding the `&String` pointer (`cmp 0x65; jae`).
3. `x = ch+0x58` and `(state+0x90, x, name)` go to GOT callee `0x64e7b78`. Its `0x70`-byte `Result` (Ok tag `0x1a2`) is returned on error (`?`).
4. A `0xb8`-byte request is built at `rsp+0x80`: `Some(pdi)`, `Some(pdi)`, `x`, the Ok value, tag `0` at `+0x30` (payload not written), the 20-byte argument (`r8`) at `+0x88` and tag byte `0` at `+0x9c`. It is passed by pointer with the state, `rdx` and `r8d = 0` to a direct callee that writes the result in place.
5. No `mov rax, rdi` before return: the function uses the Rust internal calling convention (not address-taken).

## Inferences (codegen-constrained, not proven source text)

- The guard is `if name.len() <= 100` with the error in the `else` branch. The early-return `> 100` form gives `cmp 0x64; jbe` with the error inline.
- The request layout needs `a, b, x, r` grouped in one inner struct ahead of the niche-carrying enum `e`, an align-1 20-byte argument (address-like `[u8; 20]`), and a trailing `Option<[u8; 20]>` set to `None` (tag byte at `+0x9c`, frame `0x138`). Declaring the fields in the order flag, arg, inner, e fixes the store order.
- The callee keeps its `bool` argument because other callers pass `true`.

## Negative results

Exploratory runs with the same flags (outputs summarized in `offline.log`, sources not committed): early-return guard forms, flat or `repr(C)` request layouts, `bool` in place of the trailing `Option`, a fn-pointer call (C ABI sret return), and the generic body inlined into concrete wrappers (frame `0xc8`, 427 B) all failed to match.

## Unknowns

- What the GOT callee `0x64e7b78` and the submit callees `0x2c343b0`/`0x55788e0`/`0x557ac40` are; they are not matched here.
- What the two state types are, and the real types of the request fields and of the `0x158` error payload.

## Verification

```sh
make fde-index
python3 research/work-items/RE-007-node115-dex-registry-register-generic/rebuild.py --self-test
python3 -m unittest tests.test_dex_registry_register_generic_115 -v
cd research/work-items/RE-007-node115-dex-registry-register-generic && sha256sum -c MANIFEST.sha256
```

Six corruption controls (binary digest, FDE bound, overlap, two non-relocation bit flips, shifted relocation mask) must all be rejected.

## Gate status

Partial identity evidence only: 3 FDEs / 1,365 B registered for dex-registry (2 FDEs / 910 B in the first commit, `0x557d9f0` / 455 B newly registered in the follow-up). The `identity` gate stays `false`.
