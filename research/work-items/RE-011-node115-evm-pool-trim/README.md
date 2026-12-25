# RE-011: the EVM pool trim

Task #3918, component `evm`. Linux x86-64 node #115 only: `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: what does `0x42119d0` keep when a pending transaction pool is too large?

| FDE | Bytes | Raw equal | Relocations | Other differences |
| --- | ---: | ---: | ---: | ---: |
| `0x42119d0..0x4212262` | 2,194 | 2,018 | 46 | 0 |

**Answer.** The 5,000 transactions with the smallest nonce gap, and among equal gaps those with the highest tip. The
rest are dropped.

## Observed in the target

- The only direct call is at `0x434dc0e` in the submission `0x434daa0`, after the insertion `0x4212270` reports a count of
  10,000 or more.
- The function takes the whole pool out and leaves an empty one with count 0.
- For every transaction it reads the sender's account through `0x3d48970`. A missing account and a failed read both give
  nonce 0. The account is read again for each transaction of the same sender.
- The gap is the transaction nonce minus the account nonce. A nonce that is already used gets the gap 100, so such a
  transaction is not removed but goes behind those with a smaller gap.
- The rows are sorted by descending gap, then ascending tip at the base fee, and popped from the back. A fee cap below
  the base fee gives no tip, which sorts lowest.
- At most 5,000 rows go back through `0x4212270` with the flag clear, so expiry and the limit of eight per sender are not
  applied again. Each keeps its original time.
- The elapsed time is computed and not used, the startup cell at `0x64f01c0` is forced and not read, and the caller's
  label "small" or "big" is not read.

## Source and assumptions

- `harness/pool/src/trim.rs` is written for this packet. Its names are not in the binary.
- **The insertion takes the time by value.** With a reference, the end of that variable's lifetime follows the call, LLVM
  rotates the loop and the counter test moves to the bottom. The node has it at the top.
- The pool code is in a library crate and its callees are private to that crate. The node reaches `grow_one` and the sort
  through the GOT and the account read and the insertion directly; the harness does so only with this split. This does
  not identify the node's crates.
- `l1_map.rs` is a short form of `src/node115-base/src/l1_map.rs` with the consuming iterator the trim needs.
- `ext.rs` is a model. The error type follows `RE-002-node115-evm-account-view-action9`: the two string variants have
  different types, or their drops would be one block. The callees are opaque, and only their signatures matter.
- `crates/` is the copy from `RE-011-node115-evm-raw-tx-arm`.

The sort was matched in `RE-001-node115-evm-pool-trim-order`, which had read the limit and the order from this function
without a compiled comparison. This packet supplies that comparison.

## Build

rustc 1.95.0, `opt-level = 3`, overflow checks, ThinLTO, 16 codegen units for the pool crate and 1 for the others.
`Cargo.lock` has no registry entry. No linker runs, so the external symbols stay undefined.

```bash
python3 research/work-items/RE-011-node115-evm-pool-trim/verify.py --rebuild
python3 -m unittest tests.test_evm_pool_trim_115
```

## Checks and limits

- One complete `.eh_frame` FDE. Every byte outside relocations is equal.
- 27 operands bind to as many different targets. All are checked, slots with their RELATIVE value or import name, and so
  are the jump table at its five uses and the call.
- Seven negative controls are rejected.
- `tools/unwind_compare_115.py` finds the CIE, personality, frame program and exception table equal, apart from the four
  padding bytes of the last record in an object. This was run once and is not part of `verify.py`.
- The code was compiled and compared, not executed. No node code was executed. The bodies of the callees are not
  compared here.
