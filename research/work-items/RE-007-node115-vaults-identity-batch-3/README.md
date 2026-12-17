# RE-007 (#3925) batch 3: vault amount helper

- Component `vaults`. Target Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- rustc 1.95.0 (59807616e 2026-04-14), opt-level 3, overflow checks, ThinLTO, 256 codegen units,
  `#![forbid(unsafe_code)]`. External crate: `tikv-jemallocator` 0.6.0 (the global allocator).

## Question and result

Does independently authored Rust reproduce the complete FDE of the vault amount helper?

| FDE | Function (inferred name) | Bytes | Outside relocations | Raw equal |
| --- | --- | --- | --- | --- |
| `[0x44a9430, 0x44a97af)` | `vault_amount` | 895 | 787/787 | 791 |

Yes, relocation-qualified. The component `identity` gate stays false.

## Observations

The behaviour is described in `vaults-amount-helper-115` and `vaults-base-conversion-115`. This packet adds the
source that compiles to the same bytes, and these details:

- The result is `perp + (spot + extra) / 100`. Both additions report an event and saturate on overflow.
- `0x3beb980` takes seven arguments. The seventh is the perps state, passed at `[rsp]`; the callee reads it at
  `[rsp+0x130]` (`0x3bebba7`). `r8` is the cap byte of the margin mode and is left unset here, because the mode is 1.
- `0x3694920` writes a tag byte at +0, an error byte at +1 and a word at +8. It is a 16-byte
  `Result<u64, one-byte code>`; the codes written there are 2, 3 and 9. An error counts as 0.
- The caller tests the tag with `test byte,1`, not `cmp byte,0`. rustc emits that when the result is moved
  through another value first. `contains_key(&0).then(|| ...)` does so; calling and unwrapping in place does not.
- The first address copy stays live across `0x3beb980`, so it has its own stack slot. That follows from a helper that
  takes the address by value and makes the call itself.

Every masked operand was compared with its target destination:

| Operand | Reconstruction | Target |
| --- | --- | --- |
| `0x44a9460`, `0x44a94cb` | address-map lookups, stub body | `0x4716be0`, `0x4716cc0` |
| `0x44a9466`, `0x44a96f2` | lazy default perp account, state word | `.data` `0x64fdaf8` |
| `0x44a9478`, `0x44a96dc` | the same lazy value | `.data` `0x64fda80` |
| `0x44a94d1`, `0x44a9738` | lazy default spot account, state word | `.data` `0x64fd9a8` |
| `0x44a94e3`, `0x44a9722` | the same lazy value | `.data` `0x64fd958` |
| `0x44a949f` | perp totals stub, separate crate | slot `0x64e6d20` to `0x3beb980` |
| `0x44a95dc` | holdings lookup stub, separate crate | slot `0x64e6498` to `0x369a210` |
| `0x44a9576`, `0x44a9656` | constant 0 | `.rodata` `0x459348`, eight zero bytes |
| `0x44a957e`, `0x44a965e` | `VecDeque` binary searches | `0x45584b0`, `0x455b7b0` |
| `0x44a9688` | holding value stub | `0x3694920` |
| `0x44a9713`, `0x44a9759` | `Once::call` GOT | slot `0x64df9f0` to `0x5c87d50` |
| `0x44a96f9`, `0x44a9700`, `0x44a973f`, `0x44a9746` | closure vtable and caller location of the lazy initialisers | `.data.rel.ro` `0x648c498`, `0x648c4c0`, `0x6476b20`, `0x6476b48` |
| `0x44a9768`, `0x44a9790` | overflow locations | `.data.rel.ro` `0x648ba50`, `0x6487460` |
| `0x44a9773`, `0x44a9798` | event report stub, separate crate | slot `0x64e4ea8` to `0x4524e40` |

## Inferences and limits

- Type, field and method names are inferred. `perps`, `spot` and `holdings` are working names for the three state
  pointers.
- The callee bodies are stubs and are not compared. `other_caller` exists only so that the constant arguments of
  `holding_value` are not propagated into its stub.
- The target's overflow locations name `l1/src/qtys/impl_ntl.rs:70:1` (the signed sum) and
  `l1/src/qtys/mod.rs:835:1` (the unsigned sum), so both additions come from operators of the quantity types. The
  harness uses two plain functions, and its location contents differ.
- Other sources could give the same bytes. No captured binary was run.

## Replay

```bash
p=research/work-items/RE-007-node115-vaults-identity-batch-3
cargo +1.95.0 fetch --locked --manifest-path "$p/harness/Cargo.toml"   # only if crates are not cached
PYTHONDONTWRITEBYTECODE=1 python3 "$p/census.py" --verify --rebuild
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_vaults_i3925_identity_batch3_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The tests flip a non-relocation byte, shift the FDE start and load the window through
`tools/byte_progress.py`. Output is in [offline.log](offline.log).
