# RE-007 (#3925) batch 7: checked ratio

- Component `vaults`. Target Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- rustc 1.95.0 (59807616e 2026-04-14), opt-level 3, overflow checks, ThinLTO, 256 codegen units,
  `#![forbid(unsafe_code)]`. No external crates.

## Question and result

Does independently authored Rust reproduce the complete FDE of the checked ratio helper?

| FDE | Function (inferred name) | Bytes | Outside relocations | Raw equal |
| --- | --- | --- | --- | --- |
| `[0x14ca350, 0x14ca3e4)` | `checked_ratio` | 148 | 136/136 | 136 |

Yes, relocation-qualified. The component `identity` gate stays false.

## Observations

The value rule is in [the finite ratio packet](../RE-001-node115-finite-ratio-clamp) and in `src/vaults`
`checked_ratio`. This packet adds the source that compiles to the same bytes, and these details:

- The clamped path and the general path each test the denominator. The two divisions share one `divsd`.
- A rejected input returns 0 in RAX and the numerator in XMM0: `0.0` after the clamp, otherwise the input. The three
  known callers do not use XMM0 in that case. The harness returns the pair `(u64, f64)` to express it.
- `control_option` runs the same checks and returns `Option<f64>`, so a rejection carries no value. It compiles to other
  bytes. `--rebuild` requires that it does not match.
- The harness test compares the two functions on 196 input pairs, including NaN, infinities, signed zero, subnormals
  and both sides of each threshold.

## Masked operands

| Operand | Reconstruction | Target |
| --- | --- | --- |
| `0x14ca395` | -1e-15 | `.rodata` `0x458fa0`, same eight bytes |
| `0x14ca3a3`, `0x14ca3bb` | 1e-15 | `.rodata` `0x459ba0`, same eight bytes |

`census.py` checks all three in the target.

## Inferences and limits

- The original probably returned `Option<f64>`, with the numerator left in XMM0 by the optimiser. No `Option` form tried
  gives these bytes, so the pair is a stand-in and the return type is not established.
- The local copy `unclamped` decides the direction of one branch (`ja` or `jbe` at `0x14ca3ab`). Without it, 5 bytes
  differ. It is not claimed to be in the original.
- The function is in another crate than its callers, which reach it through GOT slot `0x64e0058`. Two call sites are in
  `l1/src/clearinghouse/clearinghouse.rs` and one is at `l1/src/vault/mod.rs:382:34`. It is counted under `vaults`
  because the closure packet lists it there.
- Other sources could give the same bytes. No captured binary was run.

## Replay

```bash
p=research/work-items/RE-007-node115-vaults-identity-batch-7
PYTHONDONTWRITEBYTECODE=1 python3 "$p/census.py" --verify --rebuild
cargo +1.95.0 test --offline --locked --target-dir work/b7 --manifest-path "$p/harness/Cargo.toml"
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_vaults_i3925_identity_batch7_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The Python tests flip a non-relocation byte, flip a literal operand, shift the FDE start and load the window through
`tools/byte_progress.py`. Output is in [offline.log](offline.log).
