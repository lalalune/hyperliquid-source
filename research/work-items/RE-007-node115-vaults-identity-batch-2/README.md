# RE-007 (#3925) batch 2: vault creation

- Component `vaults`. Target Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- rustc 1.95.0 (59807616e 2026-04-14), opt-level 3, overflow checks, ThinLTO, 256 codegen units,
  `#![forbid(unsafe_code)]`. External crates: `chrono` 0.4.38 and `tikv-jemallocator` 0.6.0 (the global allocator).

## Question and result

Does independently authored Rust reproduce the complete vault-creation FDE?

| FDE | Function (inferred name) | Bytes | Outside relocations | Raw equal |
| --- | --- | --- | --- | --- |
| `[0x44ae320, 0x44ae805)` | `Vault::new` | 1,253 | 1,197/1,197 | 1,200 |

Yes, relocation-qualified. The component `identity` gate stays false.

## Observations

Checks, in order, with the error tag written at result +0x10:

| Condition | Tag |
| --- | --- |
| initial amount at or above `0x0ccccccccccccccc` micro-USD | `0x154`, with the amount as payload |
| initial amount below 100,000,000 micro-USD | 1 |
| name longer than 100 bytes | `0x158` |
| name shorter than 3 bytes | 3 |
| name longer than 50 bytes | 4 |
| description longer than 250 bytes | `0x158` |
| description shorter than 10 bytes | 5 |

Names of 51 to 100 bytes therefore report 4, and longer ones report `0x158`.

- The lockup is 86,400 seconds when the chain byte is 3, and 20 seconds otherwise (`.rodata` `0x454110`).
- The leader commission is 0.1, or 0.0 when the flag in `r8b` is set. The same flag selects the
  relationship tag, 0 or 1.
- A new vault has no followers. Of the last four bytes, only +0xb5 is set.
- The constructor then calls the deposit core `0x44ae810` with the vault, the leader, the initial amount, the
  time and a constant 1. An error from it drops the vault. On success the 0xb0-byte result is dropped and the
  vault is returned.
- Vault offsets: relationship +0x00, name +0x20, description +0x38, followers +0x50, commission +0x70,
  lockup +0x78, creation time +0x80, vault address +0x8c, leader +0xa0, four flag bytes +0xb4. rustc picks
  this layout, and the store order, for the declaration order in `harness/base/src/vault.rs`.

Every masked operand was compared with its target destination:

| Operand | Reconstruction | Target |
| --- | --- | --- |
| `0x44ae390`, `0x44ae3a3`, `0x44ae3db`, `0x44ae43b`, `0x44ae476` | `_rjem_sdallocx` GOT | slot `0x64df4a0` to `0x635de30` |
| `0x44ae4b4` | lockup pair 20.0, 86400.0 | `.rodata` `0x454110`, same 16 bytes |
| `0x44ae4fc` | commission 0.1 | `.rodata` `0x4593e0`, same 8 bytes |
| `0x44ae5af` | deposit stub, separate crate | slot `0x64e7bb0` to `0x44ae810` |
| `0x44ae655`, `0x44ae7f3` | `drop_in_place::<Vault>` | `0x44e0b60` |
| `0x44ae7c0` | `drop_in_place` of the deposit result | `0x44e1250` |
| `0x44ae7d7` | `memcpy` GOT | slot `0x64df508`, `memcpy@GLIBC_2.14` |
| `0x44ae7fb` | `_Unwind_Resume` | PLT `0x63f0a50` |
| `0x44ae801` | `panicking::panic_in_cleanup` GOT | slot `0x64df4c0` to `0x1680cab` |

## Inferences and limits

- Type, field and method names are inferred. The deposit core is a stub and its body is not compared.
- `DepositOutput` is a placeholder. Only its size, the call to its drop glue and the error niche
  `0x8000000000000019` are established. Neither drop glue body is compared.
- The source writes the minimum as `signed <= 0 || signed < 100_000_000`. The first half is redundant and
  was chosen because it matches: a plain `signed < 100_000_000` compiles to `cmp 0x5f5e100; jae` where the target
  has `cmp 0x5f5e0ff; ja`. Other sources could give the same bytes.
- The meaning of the flag and of chain value 3 is not established. No captured binary was run.

Probes that differ only in block order can be folded together by LLVM's MergeFunctions pass, which hides the
real result of all but one. Each probe needs a distinct constant, or its own build, to be measured.

## Replay

```bash
p=research/work-items/RE-007-node115-vaults-identity-batch-2
cargo +1.95.0 fetch --locked --manifest-path "$p/harness/Cargo.toml"   # only if crates are not cached
PYTHONDONTWRITEBYTECODE=1 python3 "$p/census.py" --verify --rebuild
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_vaults_i3925_identity_batch2_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The tests flip a non-relocation byte, shift the FDE start and load the window through
`tools/byte_progress.py`. Output is in [offline.log](offline.log).
