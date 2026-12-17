# RE-004: Node #115 `Exchange<A>` Daily Fee Sweep Twins (`0x54c6a10`, `0x54c6c90`)

Clean-room Rust 1.95.0 (`edition = "2024"`, `opt-level = 3`, `lto = "thin"`, `overflow-checks = true`, `codegen-units = 16`, 0 external dependencies) reconstruction of both `Exchange<Aux>` monomorphizations of the daily fee-sweep & builder/fee-tier dispatch driver in Linux x86-64 node #115 (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`):

- `0x54c6a10..0x54c6c8d` (`637 B`, `Exchange<AuxLive>`, 15/15 relocations bound, `0` non-relocation diffs)
- `0x54c6c90..0x54c6f0d` (`637 B`, `Exchange<AuxNoop>`, 15/15 relocations bound, `0` non-relocation diffs)

## Semantics

When `ex.is_disabled` is false:
1. If `ex.guard != 0`, iterates over `ex.dexes`, queries each dex balance for the fee address `[0xfe; 20]`, saturating-subtracts `1_000_000_000`, collects `(dex.id, amt)` into a `Vec<(u64, u64)>`, and calls `apply_transfer(ex, id, &FEE_USER, Some(amt))`, dropping any returned `BigErr`.
2. Allocates an empty `Vec<DropItem>`, invokes `update_a`, `update_b`, and `finish_vec` on the exchange fee/staking sub-structures, and cleans up via `sdallocx` / `_Unwind_Resume`.

The two `#115` FDEs differ strictly in `AuxLive` (`0x1330` prefix) vs `AuxNoop` (`0x7c0` prefix, `-0xb70` field offset shift) and their monomorphized callee addresses.

## Verification

```bash
python3 research/work-items/RE-004-node115-daily-fee-sweep-twins/verify.py
```

Performs two independent offline empty-`CARGO_HOME` ThinLTO builds, confirms byte-for-byte determinism, verifies every relocation displacement against node #115, checks 0 non-relocation byte differences across all 1,274 bytes, and runs 1,154 single-bit corruption controls across every non-relocation byte.
