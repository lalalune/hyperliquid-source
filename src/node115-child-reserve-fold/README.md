# `node115-child-reserve-fold` (Node #115, Component: `evm`)

- **Target ELF:** `artifacts/node/115/hl-node` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Primary Anchor:** `0x2962aa0` (`0x2965342..0x2965733`, EVM interpreter call-result continuation)
- **Evidence:** `research/work-items/RE-011-node115-child-reserve-fold`

## Component Ownership

This crate is **pure `evm` interpreter code** (not BOLE lending). Despite the word
"reserve" in its name, it models the `revm` interpreter child-call gas/refund reserve-word
fold from a returned `0x90`-byte call result (`+0x58` unsigned, `+0x60` signed, `+0x70`
status byte with `SpecialStatus54`) into the parent 512-byte call frame (`+0x190`/`+0x198`).
It is linked directly into `src/evm` and re-exported as `evm::fold_child_reserve`.
