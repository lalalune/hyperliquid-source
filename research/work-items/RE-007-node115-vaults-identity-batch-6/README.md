# RE-007 (#3925) batch 6: leader distribution limit

- Component `vaults`. Target Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- rustc 1.95.0 (59807616e 2026-04-14), opt-level 3, overflow checks, ThinLTO, 4 codegen units,
  `#![forbid(unsafe_code)]`. External crates: `tikv-jemallocator` 0.6.0 (the global allocator), and `rust_decimal`
  1.36.0 and `arrayvec` 0.7.9 from `src/hl-node/vendor`.

## Question and result

Does independently authored Rust reproduce the complete FDE of the helper at `0x44ac610`?

| FDE | Function (inferred name) | Bytes | Outside relocations | Raw equal |
| --- | --- | --- | --- | --- |
| `[0x44ac610, 0x44acdb8)` | `max_distributable` | 1960 | 1832/1832 | 1835 |

Yes, relocation-qualified. The component `identity` gate stays false.

## Observations

- The function takes the vault and the amount context, no account. It looks up the leader (the address at vault +0xa0)
  among the followers and returns 0 if the leader is not there.
- `least = 100 / share` is the equity at which the leader's share is worth 100. It is converted to units of 10^-6 by
  the shared `f64`-to-decimal conversion and the scaler `0x421e9d0` (mode 2, half to even; 6 digits).
- The result is `min(max(0, equity - keep), max(0, v))`. `v` is the first value `0x3beb980` returns for the vault's
  own perps account, as in batch 3. The subtraction reports an event and saturates on overflow.
- The first operand of `min` is 0 if the share is not finite or below 1e-15, if the quotient is not finite, or if a
  conversion fails. A scaled value above `i64::MAX` panics in `Result::unwrap`.
- A non-finite quotient branches straight to the zero result (`0x44aca59`), without building the error value. So the
  quotient is checked before the conversion, which has its own check.
- The conversion is inlined from another crate. With a local wrapper, the decimal stays in memory instead of registers.

## Masked operands

| Operand | Reconstruction | Target |
| --- | --- | --- |
| `0x44ac637`, `0x44ac848` | vault amount stub | `0x44a9430` (batch 3) |
| `0x44ac8ad` | location of the addition | `.data.rel.ro` `0x648b9c0`, `l1/src/qtys/mod.rs:834:1` |
| `0x44acd6c` | location of the subtraction | `.data.rel.ro` `0x648ba50`, `l1/src/qtys/impl_ntl.rs:70:1` |
| `0x44ac8b3`, `0x44acd78` | event report stub, separate crate | slot `0x64e4ea8` |
| `0x44ac905` | `memcmp` GOT | slot `0x64dfb50` |
| `0x44ac9ba` | `VecDeque` binary search | `0x45578e0` |
| `0x44aca2a`, `0x44aca49`, `0x44aca55` | 1e-15, 100, infinity | `.rodata` `0x459ba0`, `0x459498`, `0x459010`, same eight bytes |
| `0x44acadd` | `rust_decimal` binary-to-decimal conversion | `0x5c43c60` |
| `0x44acb26`, `0x44acc7b` | error drop glue, one copy per crate | `0x42320d0`, `0x44e0810` |
| `0x44acb4f` | decimal scaler stub, separate crate | slot `0x64e6468` to `0x421e9d0` |
| `0x44acc9f` | address-map lookup, stub body | `0x4716be0` |
| `0x44acca5`, `0x44acd21` | lazy default perp account, state word | `.data` `0x64fdaf8` |
| `0x44accb3`, `0x44acd0b` | the same lazy value | `.data` `0x64fda80` |
| `0x44accda` | perp totals stub, separate crate | slot `0x64e6d20` to `0x3beb980` |
| `0x44acd28`, `0x44acd2f` | closure vtable and caller location of the lazy initialiser | `.data.rel.ro` `0x648c498`, `0x648c4c0` |
| `0x44acd42` | `Once::call` GOT | slot `0x64df9f0` |
| `0x44acd51`, `0x44acd87` | std B-tree unwrap locations | `.data.rel.ro` `0x646ebd8`, `0x646aa60` |
| `0x44acd57`, `0x44acd8d` | `Option::unwrap_failed` GOT | slot `0x64df830` |
| `0x44acd94` | message of `Result::unwrap` | `.rodata` `0x7d3212`, same text |
| `0x44acd9b`, `0x44acda2` | error vtable and location of the `unwrap` | `.data.rel.ro` `0x648c598`, `0x648ba38` (`l1/src/qtys/mod.rs:847:1`) |
| `0x44acdb2` | `Result::unwrap_failed` GOT | slot `0x64df6a0` |

## Inferences and limits

- Type, field and method names are inferred. Unread fields are padding in the harness.
- The error type is a layout stand-in taken from
  [the decimal fallback packet](../RE-010-node115-l1-shared-decimal-fallback-byte-match): 418 variants, a 16-bit tag,
  unit variant 176. Here its size is 112 bytes, read from the copies at `0x44acb8c..0x44acc75`. Its other payloads only
  keep the drop glue out of line.
- The callee bodies are stubs and are not compared, except the drop glue and the decimal converter, which are compiled
  but not compared here. The harness location contents differ from the target's.
- The harness is built with 4 codegen units.
- Other sources could give the same bytes. No captured binary was run.

## Replay

```bash
p=research/work-items/RE-007-node115-vaults-identity-batch-6
cargo +1.95.0 fetch --locked --manifest-path "$p/harness/Cargo.toml"   # only if crates are not cached
PYTHONDONTWRITEBYTECODE=1 python3 "$p/census.py" --verify --rebuild
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_vaults_i3925_identity_batch6_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The tests flip a non-relocation byte, shift the FDE start and load the window through
`tools/byte_progress.py`. Output is in [offline.log](offline.log).
