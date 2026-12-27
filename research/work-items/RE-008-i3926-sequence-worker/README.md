# RE-008 #3926 · Registration at the sequence map limit

Consensus, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference adeb079f57. Does a full map stop either of the two output attempts?

The unprofiled path skips insertion at a million entries even for a
duplicate key. On normal return the worker still advances its sequence
with saturation and attempts both sends. The model tests this at the real
limit. The argument below joins previously separate comparisons.

## Evidence

* The [registration trace](../RE-001-node115-transaction-sequence-registration/README.md)
  leaves the helper opaque. At 0x5a7d751 the worker loads its Arc at +0x20.
  It passes the payload (+0x10 from the allocation), the 32-byte key address,
  the address of the sequence at worker +0xc8 and the tag address as four
  words starting at rsp+0x150. The first argument is allocation +0x38.
* At 0x4f1e2e9 a zero byte at first argument +0x20 selects 0x4f1e345.
  This is payload +0x48. The wrapper moves the bundle from rsi to rdi,
  restores its stack and tail-jumps to the
  [bounded store](../RE-008-node115-agy-consensus-b1/README.md).
  The store reads words zero, one and two, then dereferences the sequence
  and saves the value at rsp+0x28 before acquiring the lock.
* After the uncontended acquisition and clock helpers, 0x4fbb535 compares
  the qword at payload +0x20 to 999,999. Unsigned above jumps to release.
  Otherwise the two 16-byte key halves and saved sequence go to
  [map insertion](../RE-012-i3927-fx-key-map/README.md) at 0x4ef8240
  with the table at payload +8. The cap check precedes any lookup.
  Another flag at payload +0x2f0 controls sampling after release.
* At 0x5a7d7c3 the caller reloads the sequence and saturates the increment.
  The [two sends](../RE-008-i3926-timed-push-581acb0/README.md) follow.
  The inference assumes normal helper returns and ordinary clock behavior.
  No claim covers tracing, sampling, contention or panic equivalence.

## Comparison and reproduction

The poll's entire Rust symbol is 2,514 bytes. The node FDE
[0x5a7d380, 0x5a7dcdb) is 2,395 bytes. No aligned credit or placement.
The records list three switch reads, a receive decrement, reservation,
wake claim, release and callback for each send, and the intervening 70 ms
operand. These are static instruction locations in order. A closed sender
can skip a wake. Rust calls find_block inside each push where the node
calls separate push functions. The compiler also removes unused tracing
arguments. The model uses Chrono UTC and tiny-keccak v256 for the observed
clock and identifier operations. The packet does not prove their complete
runtime equivalence or the original type layout.

From the root with Rust 1.95.0 on Linux x86-64, Capstone and the repository
Python dependencies, run

```sh
python3 -B research/work-items/RE-008-i3926-sequence-worker/verify.py --rebuild
python3 -B -m unittest discover -s tests -p test_consensus_sequence_worker_115.py
```

The rebuild compares the full unlinked symbol and nine relocation roles.
Only the synthetic tests execute. They use the system allocator, a fixed
clock, eight combinations of closed outputs and time overflow, and a
separate five-message run around the capacity boundary. Removing one
entry after two skipped writes admits the fifth message with sequence 45.

MIT Rust adapted from the linked repository models, the
[worker ownership probe](../RE-008-i3926-links-drop-5a3abe0/README.md)
and the message and allocator definitions in consensus identity batch 18.
The node capture is read as data. No acceptance gate changes.
