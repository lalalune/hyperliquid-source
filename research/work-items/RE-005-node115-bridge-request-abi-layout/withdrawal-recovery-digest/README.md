# RE-005 #3917 bridge withdrawal request to recovery digest

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base f7a08fa8d48366fb80d3ff7a2863a1328d5f3dd8.

## Reproduce

From the repository root run

```sh
p=research/work-items/RE-005-node115-bridge-request-abi-layout
bash "$p/withdrawal-recovery-digest/run.sh"
bash "$p/withdrawal-agent-words/run.sh"
bash "$p/withdrawal-envelope-dispatch/run.sh"
```

The log includes versions, source hashes, ELF VA ranges and bytes and
ends with the summary lines from both sibling runs. Checkout prefixes
and trailing whitespace removed. Only synthetic offline Rust and static
models run. No captured execution, keys, signing or recovery.

## Evidence

Change types: non-ui
Test results: 19 Cargo tests per build. Both opt levels matched 554,816 bytes over 1,204 cases each. Sibling replays passed 11,655 and 6,252 cases per level.
Proof of change: src/node115-bridge-request-abi/src/tracker.rs now supplies the success conversion previously injected into process_converted_withdrawal. The probe compares ten hashes and the full digest passed to the recovery callback, plus the 112-byte caller output including untouched bytes.
Runtime logs: [offline.log](offline.log)

ELF VA 0x44d72ed selects 0x4526e40. Its first call resolves to
0x4526230. The established tag-five path through 0x44e96a0 writes
[6,0,0,4,4] (see RE-005-node115-bridge-request-token-path and the
parent layout record). **Historical disagreement** emerged when checking
the parent synthetic-vector.json. Its verify-vector.py puts the dynamic
offset fifth. That reproduces a0d4d56c… but contradicts the producer
and ordered writer. Keeping those same fields and placing the offset
first yields 43944f31… . Replay checks both, retaining the old digest as
a negative control. The older standalone check also stopped at OpenSSL
3.0.13 rejecting -KECCAK-256. This replay uses the target-derived
Python sponge and the existing MIT Rust Keccak in the probe instead.

After the successful lookup at 0x4526eec, 0x4526efd..0x4526f31 joins
20 resolved bytes and the request hash. RE-005-node115-bridge-preimage
establishes the two-word padding. Slots at 0x4526fd6 and 0x4527007
absorb and finalize it. The producer stores source byte 61 hex,
connection at +0x18 and mode-selected chain at +0x38, clearing the
upper limbs. The compare at 0x452704b and conditional move at
0x452705c select 42161 for mode 3 and 421614 otherwise.

0x44d734e forwards that record. At 0x46e1d9d the name Exchange,
version 1, present zero address and absent salt select the exact
mask-15 rows in RE-005-node115-domain-separator/domains.tsv.
Replay checks the separators against the target round constants.
The type names come from immediates in 0x14cef90. Field types and
order follow RE-010-node115-action-signer-entry and the sibling
Agent packet. 0x46e1f92 and 0x46e1fc0 hash the envelope before the
0x44d73c1 recovery call. See also RE-010-node115-withdrawal-signatures
for the separate action-dispatch implementation.

## Comparison and limits

Four modes each exercise the published input, zero, limit minus one,
limit and maximum. Flip each of 1,184 bits spanning the caller and
resolved contract. Reject alternate source, exchanged words, wrong
chain and offset-last layout. A synthetic recovery failure echoes eight
digest bytes so early rejection and recovery exits remain distinct.
The injected hash function must compute Keccak-256. Its invocation
sequence is a logical decomposition. Native allocation, registry
resolution, failure formatting and signature recovery remain outside
this result. No codegen comparison, masks, registration or gate.
Next resolve the lookup selector at 0x4526eda through 0x154ad50 and
distinguish the absent-entry exit at 0x45270af.
