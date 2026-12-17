# RE-005 #3917 bridge withdrawal from registry through active validator vote

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base 1c66c766ea5b4dc3e53b3cf1787cd95a746db554.

## Reproduce

From the repository root

```sh
p=research/work-items/RE-005-node115-bridge-request-abi-layout
for part in withdrawal-roster-caller withdrawal-signer-resolution withdrawal-registered-caller
do
    bash "$p/$part/run.sh"
done
```

[offline.log](offline.log) contains versions, Rust input and lock hashes,
the first replay and the final result lines of both sibling replays.
Checkout prefixes and trailing spaces removed. Build flags in run.sh.
Static offline comparison only. Synthetic recovery responses.

## Evidence

Change types: non-ui
Test results: Each profile passed 19 Cargo tests. Both opt 0 and 3 matched 984,000 bytes over 3,936 cases. Sibling replays passed 5,008 and 4,212 cases each.
Proof of change: src/node115-bridge-request-abi/src/tracker.rs previously accepted unrelated lookup replies and stake history. process_roster_withdrawal derives both from one active roster and preserves the prior request and digest writes in the lookup buffer.
Runtime logs: [offline.log](offline.log)

ELF VAs and FDE hashes in the log. At 0x44d72c4 through 0x44d72d6
the second address ends at RSP+41 exclusive and the scalar words occupy
[48,64). The tag-five cleanup table at 0x7cfc10 sends control straight
to 0x44d7343. Conversion stores at 0x46e200f..0x46e201a replace [0,33).
Recovery uses a separate result beginning at +112. On address equality
0x44d749a receives RSP again. The lookup interpreter runs against the
staged image and the failure arm copies all 112 bytes. Thus [33,41)
still holds input[120,128) on both failures. The epoch miss also erases
digest bytes at scratch[8,16). Gaps [41,48) and [64,112) use synthetic
prefill. No native padding values are asserted.

R12 supplies the epoch at +88 and is pushed at 0x44d7763. Six pushes,
0x328 frame bytes and the return address put it at +0x360 in 0x368acd0.
0x368ad79 and 0x3686e68 read the same epoch. The two threshold calls
surround 0x3cddd50. See withdrawal-active-quorum and withdrawal-history-rollup
for the reduced weight semantics. A resolved stable pair cannot take
the vacancy branch. The Rust projection eagerly reduces weights and
models the final selection and vote, excluding temporary clone and drop.

## Comparison and limitations

The oracle reuses the registered caller's domain vectors and target
Keccak model. It decodes staging displacements, interprets the full
0x36ca5b0 lookup with tree and ring fixtures and computes the final
comparison via low borrow and high limbs. Other caller branches are
modeled from the selected instructions. Each record compares outcome,
logical hash count, digest, 112 output bytes and 104 stored bytes
without masks. Assertions also check selection and row count.

Four modes times twelve scenarios times 82 inputs include the amount
boundary and every thirteenth bit flip. Controls include a high-bit
epoch alias, final address byte mismatch, duplicate address, failed
recovery, wrong recovered address, missing pair, conflicting selection,
exact two-thirds, stake saturation, total overflow and zero weight.
Status 1 selected 960 times, 2 updated 960 times and 3 conflicted 320
times. Of 1,696 early exits, 640 forwarded lookup errors.

Assumes sorted unique keys, stable inputs, valid contracts and empty
secondary stores. Recovery, contract initialization, allocator behavior
and full compiled equivalence remain open. No registration or gate
requested. Next trace recovery reply construction at 0x1536a90,
including its error payload and the 72-byte argument layout.
