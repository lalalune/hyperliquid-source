# `node115-bole-user-reply` (Node #115, Component: `evm`)

- **Target ELF:** `artifacts/node/115/hl-node` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Primary Anchor:** `0x38e5d00` (HyperEVM read precompile `0x0000...0811`)
- **Evidence:** `research/work-items/RE-004-bole-user-reply-115`

## Component Ownership

This crate is owned by **`evm`** (`l1/evm/hyper_evm.rs`), not `exchange`/`clearinghouse`,
because its entrypoint `0x38e5d00` is HyperEVM read precompile `0x0811`: it enforces the
HyperEVM read-precompile gas charges (`input.len() <= 2000`, `1000 + 33 * in`,
`first + 33 * 128`), error check order (`0xfa` / `0xf1`), and 128-byte (4-word) EVM ABI
reply encoding. The underlying BOLE user lending state belongs to `exchange`/`clearinghouse`
(`l1/bole`) and is supplied as read-only inputs.
