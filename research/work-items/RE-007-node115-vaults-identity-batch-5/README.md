# RE-007 (#3925) batch 5: withdrawable amount

- Component `vaults`. Target Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- rustc 1.95.0 (59807616e 2026-04-14), opt-level 3, overflow checks, ThinLTO, 4 codegen units,
  `#![forbid(unsafe_code)]`. External crate: `tikv-jemallocator` 0.6.0 (the global allocator).

## Question and result

Does independently authored Rust reproduce the complete FDE of the withdrawable-amount helper?

| FDE | Function (inferred name) | Bytes | Outside relocations | Raw equal |
| --- | --- | --- | --- | --- |
| `[0x44abfb0, 0x44ac60e)` | `max_withdrawable` | 1630 | 1502/1502 | 1504 |

Yes, relocation-qualified. The component `identity` gate stays false.

## Observations

- `equity` is the vault's own amount plus that of every child, inlined here and matched separately at `0x44aad40`.
  An account that does not follow the vault gets 0.
- `amount = equity * share`, limited to the `i64` range, with a non-finite product taken as 0.
- For the leader (`user` equals the address at vault +0xa0) a part must stay in the vault:
  `keep = max((equity - amount) * (0.05 / 0.95), 100_000_000)`, and `amount` is reduced by `keep`. Both subtractions
  report an event and saturate on overflow.
- The result is `max(0, min(amount, v))`, where `v` is the first value `0x3beb980` returns for the vault's own perps
  account: the same call, with the same arguments, as in batch 3. `src/vaults` `max_withdrawable_for_user` covers the
  share and leader arithmetic but not this last limit.
- The perps pointer is read from the context before the product is computed. Reading it afterwards gives the same
  size with two instructions in another order.

## Masked operands

| Operand | Reconstruction | Target |
| --- | --- | --- |
| `0x44abfd4`, `0x44ac1d6` | vault amount stub | `0x44a9430` (batch 3) |
| `0x44ac23d` | location of the addition | `.data.rel.ro` `0x648b9c0`, `l1/src/qtys/mod.rs:834:1` |
| `0x44ac5c3`, `0x44ac5ea` | locations of the subtractions | `.data.rel.ro` `0x648ba50`, `l1/src/qtys/impl_ntl.rs:70:1` |
| `0x44ac243`, `0x44ac5cf`, `0x44ac5f6` | event report stub, separate crate | slot `0x64e4ea8` |
| `0x44ac28f` | `memcmp` GOT | slot `0x64dfb50` |
| `0x44ac330` | `VecDeque` binary search | `0x45578e0` |
| `0x44ac3b9`, `0x44ac47a` | -2^63 | `.rodata` `0x459808`, same eight bytes |
| `0x44ac3c7`, `0x44ac3e2`, `0x44ac488`, `0x44ac49c` | 2^63 | `.rodata` `0x459360`, same eight bytes |
| `0x44ac3f6`, `0x44ac4ad` | largest `f64` below 2^63 | `.rodata` `0x458e50`, same eight bytes |
| `0x44ac461` | 0.05 / 0.95 | `.rodata` `0x459240`, same eight bytes |
| `0x44ac4f9` | address-map lookup, stub body | `0x4716be0` |
| `0x44ac4ff`, `0x44ac578` | lazy default perp account, state word | `.data` `0x64fdaf8` |
| `0x44ac50d`, `0x44ac562` | the same lazy value | `.data` `0x64fda80` |
| `0x44ac534` | perp totals stub, separate crate | slot `0x64e6d20` to `0x3beb980` |
| `0x44ac57f`, `0x44ac586` | closure vtable and caller location of the lazy initialiser | `.data.rel.ro` `0x648c498`, `0x648c4c0` |
| `0x44ac599` | `Once::call` GOT | slot `0x64df9f0` |
| `0x44ac5a8`, `0x44ac602` | std B-tree unwrap locations | `.data.rel.ro` `0x646ebd8`, `0x646aa60` |
| `0x44ac5ae`, `0x44ac608` | `unwrap_failed` GOT | slot `0x64df830` |

## Inferences and limits

- Type, field and method names are inferred. Unread fields are padding in the harness.
- The callee bodies are stubs and are not compared. The harness location contents differ from the target's.
- The match needs 4 codegen units; 1, 2, 3, 5, 6, 8, 16 and 256 do not match.
- Other sources could give the same bytes. No captured binary was run.

## Replay

```bash
p=research/work-items/RE-007-node115-vaults-identity-batch-5
cargo +1.95.0 fetch --locked --manifest-path "$p/harness/Cargo.toml"   # only if crates are not cached
PYTHONDONTWRITEBYTECODE=1 python3 "$p/census.py" --verify --rebuild
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_vaults_i3925_identity_batch5_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The tests flip a non-relocation byte, shift the FDE start and load the window through
`tools/byte_progress.py`. Output is in [offline.log](offline.log).
