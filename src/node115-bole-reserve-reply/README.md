# `node115-bole-reserve-reply` (Node #115, Component: `evm`)

- **Target ELF:** `artifacts/node/115/hl-node` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Primary Anchor:** `0x38e64b0` (HyperEVM read precompile `0x0000...0812`) and its utilization/two-slope helpers (`0x36a08b0`, `0x36a09f0`, `0x36a0b30`)
- **Evidence:** `research/work-items/RE-004-bole-reserve-reply-115`

## Component Ownership

This crate is owned by **`evm`** (`l1/evm/hyper_evm.rs`), not `exchange`/`clearinghouse`,
because its entrypoint `0x38e64b0` is one of the 21 HyperEVM read precompiles
(`0x0800..=0x0814`) enforcing the HyperEVM precompile gas schedule (`input.len() <= 2000`,
`1000 + 33 * (in + out)`) and encoding the 256-byte (8-word) EVM ABI reply. The underlying
BOLE lending reserve state records are produced and mutated by `exchange`/`clearinghouse`
(`l1/bole`) and passed here as read-only inputs.
