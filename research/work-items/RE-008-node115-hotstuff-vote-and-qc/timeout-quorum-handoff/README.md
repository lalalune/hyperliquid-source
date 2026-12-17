# RE-008 #3926 consensus timeout storage to weighted quorum

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base 12e7c217910422d47bcde9e59bb3df9a743b557a. Independent MIT Rust.

## Reproduce

At repository root, versions in after.log and trace.log.

```sh
d=research/work-items/RE-008-node115-hotstuff-vote-and-qc
for p in "$d/timeout-signer-round" "$d/timeout-quorum-handoff"; do
  python3 "$p/trace.py" | diff - "$p/trace.log"
done
cargo test --offline --locked --manifest-path src/node115-consensus/Cargo.toml
make verify catalogue-check
```

## Evidence

Change types: non-ui
Proof of change: before.log shows missing handler exits on the base with
the new tests. voting.rs now feeds admitted, ordered rows to the weighted
check with the original stake provider and context. Duplicate and QC-only
exits bypass amplification. Tests exercise the complete modeled call.
Test results: 62 passed, including five timeout_ingress tests. Both
traces replayed identically. This trace detects 40/40 instruction edits.
Runtime logs: after.log has offline Rust stdout, revision-specific source
hashes and check results including the stale shared README on the base.
trace.log retains x86-64 VA instructions, FDE hashes and four relocations.

## Implementation and comparison

0x2e097b2 passes the updated state to 0x2e112f0. At 0x2e115b4
CMOVBE selects the last tied high QC. Its +40 hex supplies the stake
lookup through 0x64e64b0. A failed lookup copies the error and exits
at 0x2e11677 before draining. An existing higher-address signer with a
missing snapshot wins a tie over a newly admitted lower address in the test.

0x64e8780 resolves to 0x595bc40. Its slot 0x64e6a98 selects 0x4d3e1a0,
whose CMP/SBB/SETB tests twice total below three times signed across two
words. The additional participation comparison uses SETA. With weights
3 and 1 and fraction 0.5 the first signer clears stake but fails count.
The independent amplification comparison uses saturating multiplication
at 0x2e118dc and 0x2e11ac8. A total of u64::MAX suppresses amplification
even when the full-width quorum passes. Equality at one and two thirds
is covered separately with the count check disabled.

The stored boolean in r12b gates the drain after amplification.
0x2e119c2 passes local round to 0x5960010 via 0x64e8788. In the two-row
fixture remote rounds 501 and 900 produce TC 500 and local successor
501. AL from 0x2e19920 gates 0x2e13ea0.

## Limits

Synthetic recovery and logical sorted map inputs. The proposal call is
represented by should_try_propose. No captured execution, compiled
comparison, masks, placement, helper closure or full gate. Next trace
the proposal guard at 0x2e13ea0 after TC advancement.
