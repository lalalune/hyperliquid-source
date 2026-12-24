# RE-011: store one account in the EVM state

Task #3918, component `evm`. Linux x86-64 node #115 only: `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: which source gives the complete body of `0x38c2a40`? The operands, the callees and the source outline
come from `RE-011-node115-evm-account-put-model`, which reached the 226 instructions at 959 bytes. That packet
says the row is "dropped unread" and its model always writes the code. Both are wrong: the row decides whether
the code is written.

| FDE | Bytes | Raw equal | Relocations | Other differences |
| --- | ---: | ---: | ---: | ---: |
| `0x38c2a40..0x38c2df9` | 953 | 856 | 26 | 0 |

## Observed in the target

- Empty code is dropped. With code, a hash of zero or Keccak-256 of the empty string is replaced by the hash of
  the code. Without code, a hash of zero is replaced by Keccak-256 of the empty string.
- With code, the row of the code hash is read from the database. If the row is present, the code is not written
  (jump at `0x38c2c22` to `0x38c2c6e`). If it is missing or the read fails, `0x3c28a90` gets the code-hash state at
  +0x908, the hash and a clone of the code.
- An account with zero balance, zero nonce and the empty-code hash is removed (`0x3c27ba0`), with all slots under its
  address (`0x3c27d10`, state +0x1210). Any other account goes to `0x3c28d80`.
- The normalized account is returned.

## What closed the difference (inferred)

- The code table's read takes the hash by value and passes the table itself to the key builder `0x3d48680`.
- The code is cloned into a temporary in a small inlined helper around `0x3c28a90`.
- The code hash is copied inside the emptiness test. A copy that outlives the test gives 946 bytes.
- The address is copied for the slot removal.

Names and types are models. The other state operations have only signatures here, except in the `run` build.
`remove_other_prefix` is a harness device: a second caller keeps the prefix length an argument.

## Build

rustc 1.95.0, `opt-level = 3`, overflow checks, ThinLTO, 16 codegen units for the harness crate; 3 units give the
same body. The shared code type is in its own crate, because the node calls its `drop_slow` through a GOT slot.
No external crates. The compared build uses an allocator shim with undefined `_rjem_*` symbols and no linker.

```bash
python3 research/work-items/RE-011-node115-evm-account-put/verify.py --rebuild
python3 -m unittest tests.test_evm_account_put_115
```

## Checks and limits

- Complete `.eh_frame` FDE. Every byte outside relocations is equal.
- 15 operands bind to distinct target addresses. Slots are checked with their RELATIVE values, and the three
  literals with Keccak-256 of the empty string.
- 81 executed stores (row missing, present or failing; no, empty or real code; three hashes; three
  balance and nonce pairs) give the operations of a separate Python model. No node code was executed.
- Nine negative controls are rejected. One restores the unconditional write, which differs in one byte.
- Not compared: unwind data, LSDA and the final linked placement.
