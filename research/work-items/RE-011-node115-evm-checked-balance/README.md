# RE-011: contract balance checked against storage

Task #3918, component `evm`. Linux x86-64 node #115 only: `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: what does the projection `0x5ace330` compute? `RE-011-node115-evm-queries-and-readers` left it
open as the next step behind the address queries `0x5480200` and `0x5480650`.

| FDE | Bytes | Raw equal | Relocations | Other differences |
| --- | ---: | ---: | ---: | ---: |
| `0x5ace330..0x5ace708` | 984 | 955 | 8 | 0 |

## Observed in the target

- Input: a record of four references (contract address, state, account address, one-byte mode) and one
  owner address. Output: an optional 32-byte word.
- `0x4345480` reads a word for (state, contract, owner). No word gives no result.
- For any owner other than the account, that word is the result.
- For the account itself, the contract's storage word (slot `0x64e6cc8`) must be equal to it. If it is not, there is
  no result.
- The storage key is `keccak256(account padded to 32 bytes, 9)` for modes below 2. Mode 2 uses the 32 bytes at
  `0x457580` and other modes those at `0x458560`.
- These two values are the same hash of the address constants at `0x929a78`
  (`0x0b80659a4076e9e93c7dbe0f10675a16a3e5c206`) and `0x929a8c`
  (`0x6b9e773128f453f5c2c60935ee2de2cbc5390a24`). `verify.py` recomputes both with its own Keccak.

## Inferred

- The word is a token balance and slot 9 is the token's balance mapping. The key derivation and the comparison
  suggest it; the 22 KB callee `0x4345480` is not modelled.
- Mode names (local, sandbox, testnet, mainnet) are guesses.
- The body is std's array-map wrapper around a closure. The closure alone, or in an iterator, returned its
  result differently; `[Address; N]::map` gives the node's code.
- The order in which the 32-byte key becomes four limbs is a source choice. Swapping whole limbs gave the
  node's instruction order; ruint's loop did not in this harness.

## Build

rustc 1.95.0, `opt-level = 3`, overflow checks, ThinLTO, 16 codegen units. No dependencies. The compared build
leaves the Keccak assembly and the storage reader undefined and uses no linker. The balance reader is a local
placeholder. The two placeholder callers each get a copy of the body, and the copies are equal; the node has one.

```bash
python3 research/work-items/RE-011-node115-evm-checked-balance/verify.py --rebuild
python3 -m unittest tests.test_evm_checked_balance_115
```

## Checks and limits

- Complete `.eh_frame` FDE. Every byte outside relocations is equal.
- Six operands bind to distinct target addresses. Slots are checked with their RELATIVE values.
- The `run` feature adds a Rust Keccak, one balance and one storage slot. Its 39 output lines agree with a separate Python
  model. No node code was executed.
- Seven negative controls are rejected, among them another mapping slot.
- Not compared: unwind data, LSDA and the final linked placement.
