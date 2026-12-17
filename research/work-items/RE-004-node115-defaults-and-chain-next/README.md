# RE-004 · Raw-equal zero-relocation `fees` defaults & rate-chain next · #3913

Target Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static clean-room Rust 1.95.0 rebuild only; the node is never executed.

## Claim

Three complete `.eh_frame` FDEs from the unified `fees` inventory match independently authored,
zero-dependency Rust in [lib.rs](lib.rs) **100% raw byte-for-byte with zero relocations**:

| Window ID | ELF VA | Bytes | Raw equal | Relocations |
| --- | --- | ---: | ---: | ---: |
| `node115-fees-spot-default-3d25c00` | `0x3d25c00..0x3d25c32` | 50 | 50 / 50 | 0 |
| `node115-fees-perp-default-44e9f40` | `0x44e9f40..0x44e9f8d` | 77 | 77 / 77 | 0 |
| `node115-fees-rate-chain-next-36e1b90` | `0x36e1b90..0x36e1bff` | 111 | 111 / 111 | 0 |
| **Total** | **3 FDEs** | **238** | **238 / 238** | **0** |

Build: `rustc +1.95.0 --crate-type=lib --edition=2021 --emit=obj -Copt-level=3 -Coverflow-checks=on`.
Two independent builds produce byte-identical objects; all 238 one-bit target corruptions are
rejected. Registered in `research/byte-windows/fp-fees.json`. No component gate changes.

## Reproduce

```sh
python3 research/work-items/RE-004-node115-defaults-and-chain-next/verify.py
```
