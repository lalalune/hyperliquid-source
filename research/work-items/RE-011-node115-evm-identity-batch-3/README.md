# RE-011: node #115 asset read precompiles `0x0806`, `0x0807`, `0x0808`, `0x080e`

Issue #3918, component `evm`. Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF virtual addresses.

**Question:** does one shared reader, written independently in Rust, compile to
the complete callbacks that the dispatch table selects for these addresses?

**Result:** yes. Every byte outside the recorded relocation fields is equal.

| Function | Body | Bytes |
| --- | --- | ---: |
| `0x0806` perp mark price | `0x38e76f0..0x38e7c86` | 1,430 |
| `0x0807` perp oracle price | `0x38e8e40..0x38e93d5` | 1,429 |
| `0x0808` spot price | `0x38e35f0..0x38e3b36` | 1,350 |
| `0x080e` best bid and offer | `0x38e0100..0x38e0693` | 1,427 |
| Node error to precompile halt, used by all four | `0x3d4eb60..0x3d4ebb4` | 84 |

## Observations

- All four decode the Solidity tuple `(uint32)` through `0x3896ec0`. The gas
  checks and the `Invalid input` text are those of the address reads (batch 2).
- Any node error becomes text in the halt variant that holds a string. Its
  success value has tag `0x8000000000000001 + 0x23`.
- `0x0806` and `0x0807` check the asset against the DEX table (stride `0x510`,
  asset count at `+0x10`). A missing DEX or index gives node error tag `0x64`.
  They then read a 96-byte row at `+0x150`: `0x0806` at `+0x20`, `0x0807` at `+0`.
- `0x0808` resolves assets `>= 100000000` whose offset ends in digit 0 or 1
  through slot `0x64e5b38`; a perp result is tag `0x195`. Other assets must be
  below 10,000 and below the spot count, else the error is tag `0x66`.
- `0x080e` resolves every asset through that slot. Spot uses `0x64e4eb8`; perp
  indexes 512-byte DEX rows and 288-byte books, then calls `0x46df5c0`.
- A perp asset that passes the check but has no row or book panics. The
  locations are `oracle.rs:433:18` (`0x0806`), `oracle.rs:438:18`
  (`0x0807`), `perp_dex.rs:29:29` and `books.rs:14:16`.

## Inferences and limits

- Names are descriptive. The price names follow the public precompile list.
- 35 unit variants before the string variant is the layout of `PrecompileHalt`
  in `revm-precompile` 36.0.0, 36.0.3 and 41.0.0. The exact version is not proven.
- The error drop glue has four copies in these bodies, at `0x44e0810`,
  `0x46ec470`, `0x3d57b80` and `0x42320d0`. The harness reproduces that split with
  separate crates; the node has codegen units, so the crate names mean nothing.
- `0x0808` matched only when the outcome check is inlined by ThinLTO and not
  earlier, and `0x0806`/`0x0807` only when the asset widening is. The harness
  keeps a call in both helpers for that. The original helpers may differ.
- Stand-ins model signatures and layouts only: `decode_asset`, `describe`
  (`0x46de430`), `resolve` (`0x46aac00`), `panic_message`, the `node_state`
  functions and the node error variants not listed above.
- Linked placement and the callers are not compared.
- The `evm` identity gate stays false.

## Open: `0x3896ec0`, the `(uint32)` decoder (348 bytes)

Not matched. The target inlines and vectorizes the zero check on the upper 28
bytes. The harness calls it, or with one codegen unit vectorizes it differently.

## Reproduce

`rustc 1.95.0`, release profile with thin LTO and overflow checks.

```sh
(cd research/work-items/RE-011-node115-evm-identity-batch-3 && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-011-node115-evm-identity-batch-3/harness/Cargo.toml
python3 -B research/work-items/RE-011-node115-evm-identity-batch-3/verify.py --rebuild
```

Nine controls must fail: a flipped byte, a truncated body, a shifted target, a
missing relocation, a wrong table address, an inconsistent operand binding, a
wrong argument type, a wrong panic location and a wrong conversion slot.
