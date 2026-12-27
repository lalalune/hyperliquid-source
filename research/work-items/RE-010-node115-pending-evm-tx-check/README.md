# RE-010 #3924: check of a raw EVM transaction against the pending ones

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison.
Independent MIT Rust in [main.rs](main.rs). Task: issue #3924, component `action-dispatch`.

One complete FDE, 1,329 bytes: `0x4210fa0..0x42114d1`. All three `evm_raw_tx` handlers call it. The earlier
packet [step2-b](../RE-010-node115-i3924-step2-b/README.md) had read the function and stopped at a body of
1,330 bytes.

## What the code does

- Looks up the sender in a sorted map (ring or tree) of pending transactions. No entry: accepted, tag 37.
- Skips every pending transaction whose time plus one day is not later than now.
- The same transaction hash gives code 38.
- The same nonce gives code 42 when the new transaction does not pay enough: its fee must reach 110% of the
  old one (`fee * 110 / 100`, 128 bits; an overflow also gives 42). The priority fees are compared in the same way,
  but only if both are present and not zero.

## What moved the last bytes

- The two fee rules sit in a method of the transaction, `old.underpriced(new)`.
- The day limit sits in its own function that takes both times by reference.
- The early return for "no pending transactions" comes before the loop. With the loop inside `if let`, the spill
  slots change and the body has 1,316 bytes.
- The old fee is divided before the new fee is read, and the priority fee rule is an `if` that returns `true`.
  As one final expression it swaps two registers in 12 instructions.

## What is compared

- Text: the exact FDE extent. The compiled body differs from the node only inside its 15 operand fields; 1,270 of
  1,329 bytes are equal. The registered window is this compiled body, with the fields left open and listed.
- As a check of the operands, the verifier puts the stated addresses of [plan.json](plan.json) into the fields and
  requires the result to be the node's text. The plan is read from the node. So this shows that each operand is
  consistent, not that the rebuilt callees are the node's.
- Callees must be FDE starts, GOT slots are checked by content, the jump table and the constants by value.
- CIE, CFI and the exception table are equal to those of the node.

## Which parts are the node's

- `support::add_seconds` and its callees `duration_from_seconds`, `overflowing_add_signed` and `add_days`
  (chrono 0.4.38) come from the locked harness of
  [RE-001-i3917-bridge-retain-predicates](../RE-001-i3917-bridge-retain-predicates/README.md).
- `Tx` has the size, the variants and the four fields that this function reads (two fees, nonce, hash cell). Its other
  fields are padding. It is not the transaction type of the node.
- `Tx::hash` stands for `0x3ef3bd0` and `position` for `0x4551fd0`. Only the calls are compared here.
- The reply type has the size of the node's. Only the tag and the code are typed.
- Names are chosen here. They are not symbols from the node.

The component's `identity` gate stays open.

## Reproduce

Python 3 with Capstone 5, rustc 1.95.0 with the `x86_64-unknown-linux-gnu` target and the vendored sources named above.
Options: opt-level 3, overflow checks, ThinLTO, 16 codegen units, `-Csave-temps`, no linking.

```sh
p=research/work-items/RE-010-node115-pending-evm-tx-check
python3 -B "$p/verify.py"
python3 -B "$p/verify.py" --rebuild
python3 -B -m unittest tests.test_action_dispatch_pending_evm_tx_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) has the output of these runs. The captured node was not executed.
