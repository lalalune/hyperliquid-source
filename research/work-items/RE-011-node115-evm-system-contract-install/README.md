# RE-011: system contract installer of the EVM state

Task #3918, component `evm`. Linux x86-64 node #115 only: `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: what does `0x434d2c0` do, and which source gives it?

| FDE | Bytes | Raw equal | Relocations | Other differences |
| --- | ---: | ---: | ---: | ---: |
| `0x434d2c0..0x434d930` | 1,648 | 1,443 | 52 | 0 |

`install(state, address, code bytes)` puts one system contract in the EVM state. Source: `harness/src/main.rs`.

## Observed in the target

- `0x434bda0` calls it three times, for the addresses `0x3333…33`, `0x2222…22` and `0x5555…55`, in this order.
- It hashes the bytes (`0x467ed80`) and reads the account (`0x3d48970`). A missing account **or a read error** gives
  the default account: balance 0, nonce 0, code hash of the empty string.
- It reads the stored code by hash (`0x3d48830`); an error counts as missing here too. If the stored code equals the
  bytes and the account already has this hash, it returns. **Then the slots below are not written either.**
- Otherwise it makes a new bytecode (`0x4325cd0`), puts the lazily computed hash in the account and writes code
  (`0x3c28a90`) and account (`0x3c28d80`). Balance and nonce are kept.
- An account with balance 0, nonce 0 and the empty code hash is removed (`0x3c27ba0`), with all slots under its
  20-byte address (`0x3c27d10`).
- For `0x5555…55` it also writes three storage slots:

| Slot | Value |
| ---: | --- |
| 0 | short string `Wrapped HYPE`, length byte 24 |
| 1 | short string `WHYPE`, length byte 10 |
| 2 | 18 |

  A value of 0 would remove the slot (`0x3c27a20`); others replace it (`0x3c287d0`).

## What the match needed

- The table helpers are not `#[inline]` and sit in another module than `install`. ThinLTO inlines them late, so the
  comparisons with zero still load the zero from memory.
- The two reads are helpers of their own, `Result` to `Option`. This sets the order of the stack slots.
- The three slots are written in a loop over an array. Three separate calls give other stack slots (1,681 B or more).
- The empty check copies the code hash in a scope of its own (`Account::is_empty`). With the copy alive during the
  removal the function has 1,703 bytes.
- The slot key declares the address before the index, while the index comes first in memory.

## Inferred

- All names. Slots 0 to 2 as name, symbol and decimals follow from the values and the usual layout of a wrapped
  native token.
- The bytes do not tell `unwrap_or_else(|_| None)` from other forms that move the error out before the drop.
- The error type is a layout model: tags 0 and 1 own nothing, 2 owns a thin box, 3 and 4 own text, 5 is `Ok`.

## Build

rustc 1.95.0, `opt-level = 3`, overflow checks, ThinLTO, 16 codegen units for the harness crate. `bytes` 1.11.1 is the
vendored copy. The lockfile has no registry entries. The allocator shim leaves the `_rjem_*` symbols undefined and no
linker runs.

```bash
python3 research/work-items/RE-011-node115-evm-system-contract-install/verify.py --rebuild
python3 -m unittest tests.test_evm_system_contract_install_115
```

## Checks and limits

- One complete `.eh_frame` FDE. Every byte outside relocations is equal.
- 29 symbols bind to 28 targets, all checked, slots with their RELATIVE values. The two copies of the empty code hash
  in the harness are one constant in the target.
- The ten constants behind relocations have the expected content in the target, and `--rebuild` compares the
  constants of the rebuilt objects with it. The slice panic location is bound by address only.
- `tools/unwind_compare_115.py` finds the unwind record and the exception table equal. This was run once on the
  rebuilt object and is not part of `verify.py`.
- Eight negative controls are rejected.
- The callees are stand-ins; only their signatures matter here and their bodies are not compared. The source was
  compiled and compared, not executed. No node code was executed. The final linked placement is not compared.
