# RE-008 · #3926 · Vote on a proposal (0x2e07a00)

- Component: consensus. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Question: when does a #115 validator vote for the block of its current round, and what does it do when it cannot?
- Claim status: observation for bytes, destinations, data and unwind records; inference for names and source shape.
  No gate is requested.

## Findings

The #115 FDE 0x2e07a00..0x2e08745 (3,397 bytes) is a method of the consensus state. It is equal outside its 47 relocation fields,
and equal in full after S + A - P. CIE, FDE and exception table are equal.

1. Nothing happens before the earliest voting time (state + 0xb90), or if the state already voted in this round or a later one.
2. The first pooled block of the round is taken. Its round is that of its parent certificate plus one, saturating.
3. Its ancestors are walked down to the committed round or the genesis hash (all zero).
   - An ancestor with an unknown batch gives a request with reason 3, an unknown parent one with reason 4. A request is queued as a message.
   - Each block must be strictly later than its parent. The parent of the first block counts as 1970-01-01.
4. Every batch of the block must be known, have an unused signer and nonce, pass the batch policy (pool + 0x248), and be neither
   among the pending ancestors' batches nor among the committed ones.
5. The batch sizes, summed with saturation, may not exceed 5,000,000.
6. The vote is made, and dropped if this node is not a validator of the epoch or the flag at state + 0x8d0 is set, or if the block's
   time is more than 3.5 s ahead of the clock.
7. The vote is signed and queued for the leader of the next round. The voted round is stored, and the next vote waits 0.05 s when
   the flag at state + 0xbd4 is set, otherwise 0.0 s. Without a leader nothing is stored.

The match also fixes source shape:

- **Admission is a function of the nonce index and the policy.** As a method of the pool it gives 3,426 bytes: the field addresses
  are then computed in another order, and 0x8000000000000001 stays in rbp instead of r12.
- **The committed index is a set.** #115 calls one tree lookup, 0x243c7c0, for it and for the ancestors' batches.
- **The round is computed through a closure.** Without it the function has 3,422 bytes.
- **The sum tests the overflow flag and saturates only then.** A plain `saturating_add` gives 3,381 bytes.

## Limits

- Only this function is credited. Callees are bound by address and not compared here. 0x2e20050, which makes the requests, has no
  match in the repository yet.
- Functions that are only called have opaque bodies in the model. `Error`, `Selector`, `Policy` and `Batch` have just the fields and
  sizes that this function shows.
- `weigh!`, `others`, `drops` and the module `second` are scaffolding: they stand for the other callers in #115 and decide the codegen
  units, and with them which library functions are inlined. They are no claim about #115 source.
- Names are inferred.

## Reproduce from the repository root

Needs rustc 1.95.0, cargo, pyelftools and the vendored crates. No registry, network or captured execution. Takes about a minute.

```bash
P=research/work-items/RE-008-node115-c3926-try-vote
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 -B "$P/verify.py"
```

[validation.txt](validation.txt) is its output: two clean builds, one flipped bit in every byte, changed operands and
constants, and seven source edits that must not match. [Comparison](records.json), [unlinked body](rebuilt.hex).
