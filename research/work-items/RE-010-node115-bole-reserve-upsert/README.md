# RE-010 · how #115 creates and patches a borrow-lend reserve

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component: exchange (borrow-lend). Refs [#3929](https://github.com/lalalune/hyperliquid-source/issues/3929).
Base `00eb2f1cc`. Addresses are ELF virtual addresses with half-open ranges.

**Question:** what does `0x36a1330..0x36a1c1b` write, and when does it refuse?

An [earlier packet](../RE-006-node115-element-argument/) found that this function fills
eight fields of a 0xb0-byte map value. The crate built from it left every other field
zero, and a test asserted that. The target writes them, and this is one path of a larger
operation.

## Observations

[verify.py](verify.py) interprets the authenticated bytes with `tools/x86_115.py`.

**Identity.** The value is the reserve record that the [interest engine](../RE-010-node115-bole-reserve-interest-engine/)
reads. The format strings used by `0x369f950..0x369ff0e` (`0x44e81d`, `0x43e214`,
`0x43d079`) name its fields:

| Offset | Name in the target |
| --- | --- |
| `+0x00` tag, `+0x08` value | `has_ltv` |
| `+0x30`, `+0x38` | `has_min_oracle_px`, `has_max_oracle_px`; zero means absent |
| `+0x48`, `+0x50` | `borrow_state.mint_cap`, `borrow_state.user_mint_cap` |
| `+0x68`, `+0x70` | `supply_state.mint_cap`, `supply_state.user_mint_cap` |

**Check.** A configuration is valid in three shapes:

| Token | LTV | Borrow caps | Lower bound | Upper bound |
| --- | --- | --- | --- | --- |
| token 0 | none | any | any | any |
| a quote token | none | any | set | none |
| not a quote token | set | both zero | none | set |

Each borrow cap must also not exceed its supply cap. All failures are collected, in
order: "invalid config", "borrow_cap > supply_cap", "user_borrow_cap > user_supply_cap".

**Create.** If the token has no reserve, every patch field must be present. Shares and
balances start at zero and both indexes at 10^14. Price and clock come from the patch.
With an LTV, the lower bound must be explicitly cleared; setting it to 0 is refused.

**Patch.** Absent fields keep their value. Price, clock, balances, shares and indexes are
never touched, even though the patch carries a price and clock. The check runs on a copy,
so a refused patch leaves the map unchanged.

The result byte is `0x11` on success and `0x04` otherwise. The diagnostics are dropped.

## Results

- 469 check rows, each with the quote tokens in a ring buffer and in a B-tree.
- 702 operation rows (29 created, 139 patched, 534 refused), each with the reserves in a
  ring, in a small tree that the lookup converts to a ring, and in a tree of 36 or 37.
- The Rust matches every row in debug and release builds.
- 424 of 462 and 268 of 297 instructions were interpreted.

## Negative controls

Twelve one-byte changes to the target each change rows or stop the run. Nine wrong Rust
sources compile and fail.

## Reproduction

```sh
python3 research/work-items/RE-010-node115-bole-reserve-upsert/verify.py
python3 -m unittest -v tests/test_node115_bole_reserve_upsert.py
```

Python 3.12.3 and Cargo 1.95.0; [offline.log](offline.log) has the output.

## Limits

- Allocation, `memcpy`, `memmove`, string formatting and vector growth are hooks. The
  diagnostic arguments are compared, not the final text.
- [verification.json](verification.json) lists the instructions not reached, mostly
  unwinding. It also counts those reached in the map functions below.
- The collection behind `is_quote_token` maps each token to one byte. Only its keys are
  read here; what the byte means is open.
- Field names without a string in the table come from the interest-engine packet.
- When there is no LTV the word at `+0x08` is unspecified, so it is not compared.
- Machine code is not compared. No captured binary was executed, and no gate or byte
  count changes.

Next: the three callers through slot `0x64e6c08` (`0x28d7d04`, `0x5396dac`, `0x53a1bcc`),
to learn which action supplies the patch and what happens to a refusal.
