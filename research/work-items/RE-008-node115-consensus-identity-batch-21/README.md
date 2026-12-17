# RE-008 · #3926 · Timer queries and certificate clones

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Seven small functions that the consensus timer and proposal code call had no
matching Rust. What do they do, and what source compiles to them?

## Evidence

Change types: non-ui

Test results: [Offline log](validation.txt) has the two-build comparison with
2,496 corruption controls and the crate tests. Repository checks run separately.

Proof of change: [State functions](source/node.rs) with [the types they use](source/rules.rs),
[comparison](records.json), [unlinked bodies](rebuilt.hex),
[crate module](../../../src/node115-consensus/src/state_queries.rs).

Runtime logs: [Rust tests and static ELF comparison](validation.txt).
No captured execution, chain data or networking.

## Findings

Seven whole #115 FDEs, 2,496 bytes, are equal outside relocation fields and equal
in full after S + A - P.

| Function | Bytes | Called from |
|---|---:|---|
| 0x2e1b5a0, does this node propose the round | 269 | 0x2af77f0 |
| 0x2e11140, does this node have stake in a round | 427 | 0x2317b10 |
| 0x2e19800, what the timer observes | 288 | 0x2af77f0, twice |
| 0x2e08a00, encode actions and queue the bytes | 400 | 0x2e098e0, three times |
| 0x2e153d0, clone a quorum certificate | 260 | 0x2e13ea0 |
| 0x2e30040, the same clone, second copy | 260 | 0x2e13ea0 |
| 0x2e30150, clone a timeout certificate | 592 | 0x2e13ea0, 0x2e154e0, 0x2e32e60 |

- The first two compare the address at state +0xbc0 with the selected proposer and
  with the stake map. A failed lookup counts as no. Its error is dropped, not logged.
- The observation copies the words at +0xae0, +0xae8, +0x380 and +0x750. The last is the
  round of the high quorum certificate at +0x720, see
  [batch 22](../RE-008-node115-consensus-identity-batch-22/README.md). It adds a
  clone of the jailed set for the round at +0x380, or none if that lookup fails.
- Queued bytes go into the 376-byte messages at state +0x3c0 as a shared buffer.
  A failed encoding is dropped without a message.
- The quorum certificate clone reads five words, clones the signature map, then copies
  a 32-byte value. The timeout certificate clone reads its round at +0x88 first.
- With two codegen units instead of sixteen, the first four functions change size.
  The verifier checks this as a negative control. It suggests that #115 optimised
  the error drops in another unit before inlining them.
- The clones do not return the destination in rax. In these builds that happened when
  the clone had only local direct callers, and not when its address was taken.

## Limits

- Accessor, clock and encoder bodies are stand-ins. Only their arguments, results
  and addresses are compared. The proposer lookup 0x595cb30, the encoder 0x38d8980,
  the exchange error drop 0x2df6730 and the tree clone 0x245d980 have no registered
  comparison. They are bound by address and role only.
- Names are descriptive. The variants of the two error types that own memory follow
  earlier packets for the consensus error and are invented for the exchange error.
- `clone_qc` is a wrapper that keeps the derived clone out of line. One rebuilt body
  is compared with both copies. Why #115 has two copies is not known.
- Declaring the first four words as a nested struct was not told apart from scalars.
- Unwind tables were not compared.

## Reproduce from repository root

```bash
P=research/work-items/RE-008-node115-consensus-identity-batch-21
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 "$P/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/node115-consensus/Cargo.toml
```
