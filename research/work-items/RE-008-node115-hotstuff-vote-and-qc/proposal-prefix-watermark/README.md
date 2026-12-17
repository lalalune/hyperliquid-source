# RE-008 #3926 consensus proposal prefix and watermark

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base c3996872e92f74e219aac43dcb946b736142404c. Independent MIT Rust.

## Reproduce

From repository root using versions and historical hashes in inputs.log and trace.log

```sh
d=research/work-items/RE-008-node115-hotstuff-vote-and-qc/proposal-prefix-watermark
bash "$d/replay.sh" | diff - "$d/trace.log"
cargo test --offline --locked --manifest-path src/node115-consensus/Cargo.toml
make verify catalogue-check
```

## Evidence

Change types: non-ui
Proof of change: before.log retains the base compile failure for the missing continuation (driver before rustfmt). The timeout_ingress test now passes actual TC advancement and ancestry results to the selector including rejected and missing branches.
Test results: 66 passed. 768/768 synthetic Rust outputs match the static branch interpretation including 676 stores, 100 with empty prefix. 22/22 one-bit instruction mutations rejected.
Runtime logs: after.log (test output without build chatter), trace.log (offline ELF VA bytes, FDEs, controls and differential summary). No capture execution.

## Implementation and limitations

The timeout check calls the proposal FDE at 0x2e11a27. After ancestor and
state misses the 64-byte candidate holds size at +0 and hash at +16.
0x2e14b73 saturates on carry, stops on the first sum over 5000000 and
compares the pre-append count to 99 after copying. No retry of smaller rows.
Nonempty output reaches the same +0xaf0 field read by 0x2e140bc.
Empty output scans the +0x2c0 collection. As in timeout-proposal-ancestry,
the +0x18 niche selects +0x50 vs +0xa0 for the parent round. Saturating
successor above +0x380 and nonzero +0x10 length suffice. Exhaustion instead
requires exactly 1 at +0x8d1. Its wider meaning remains unknown.

ProposalStep in voting.rs assumes one coherent state and round across calls,
time-eligible rows already in final order, valid maps and successful allocation.
It projects both exclusion checks onto logical sets. No helper, relocation,
compiled byte, two-build, mask, registration or gate claim. Construction after
the store remains open. Next resolve the small candidate sort at 0x26d3cc0.
