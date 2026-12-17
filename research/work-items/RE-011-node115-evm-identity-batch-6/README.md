# RE-011: node #115 spot balance read precompile `0x0801` (`0x38e4880`)

Issue #3918, component `evm`. Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF virtual addresses.

**Question:** does independently written Rust compile to the complete function
`0x38e4880..0x38e506c`, the read callback that the dispatch table at `0x646e4e0`
selects for precompile `0x0801`?

**Result:** yes. All 2,028 bytes are equal outside 41 relocation fields
(1,873 equal before relocation).

## Observations

- Input gas is `1000 + 33 * length`, for at most 2,000 bytes. The three output
  words add `33 * 96`. Either check failing halts with out of gas.
- `0x3897020` decodes the arguments. A decode failure or a caught panic returns
  `Invalid input`.
- An asset that fits `u32`, is at least 100,000,000 and whose offset ends in 0 or 1
  goes through slot `0x64e5b38`. A perp result is node error tag `0x195`.
- A spot result indexes a table with 0x20-byte rows and uses the first word of the
  row. The index is bounds-checked at `l1/src/spot_meta.rs:590:25`.
- Any other asset is used directly. It must be below the count at spot `+0x38`,
  otherwise the node error has tag `0xfa`.
- The account map is at spot `+0x370`. A missing user reads the lazy 80-byte value
  at `0x64fd958`.
- An account's balances are a `BTreeMap` or a ring of 32-byte entries searched by
  `0x45584b0`. A missing entry returns three zero words; a found entry returns its
  three `u64` values in storage order.

`src/evm/src/address_reads.rs` implements this as `execute_spot_balance_precompile`.

## Inferences and limits

- Names are descriptive. Total, hold and entry notional are inferred names for the
  three words.
- The ring search is called with the key passed by pointer. The harness gets that
  by instantiating unrelated `VecDeque` code, which moves the search into its own
  codegen unit. That code only affects placement and is not a claim about the node.
- The asset is copied before the address, and the token check is a separate
  function returning `Result<(), _>`. Other source shapes may give the same bytes.
- `alloy-sol-types` 1.6.1 gives the target's success tag `0xc`. Version 1.7.3 has
  one more error variant and gives `0xd` at both checks; nothing else changes.
- Every callee is a stand-in for a signature and layout. Their bodies are not
  recovered here, and operand targets are checked as addresses only.
- Linked placement and the callers are not compared. Nothing was executed.
- The `evm` identity gate stays false.

## Reproduce

`rustc 1.95.0`, release profile with thin LTO and overflow checks. All
dependencies are vendored in this repository, so no registry is needed.
`alloy-sol-types` 1.6.1 is an unmodified crates.io copy under `harness/vendor`,
plus the MIT text that the published package omits. The other crates are the
trees already under `src/`.

```sh
(cd research/work-items/RE-011-node115-evm-identity-batch-6 && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-011-node115-evm-identity-batch-6/verify.py --rebuild
```

Eight controls must fail: a flipped byte, a truncated body, a shifted target, a
missing relocation, a wrong precompile number, an inconsistent operand binding, a
wrong ring search and a wrong panic location.
