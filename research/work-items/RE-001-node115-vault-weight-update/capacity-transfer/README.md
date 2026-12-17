# RE-010 #3925 vaults — actual capacity before transfer admission

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
MIT. Working base 1cf71f84b2df0528498ade0ca20570a7ec842654.

## Evidence

Change types: non-ui

Proof of change: ledger-transfer supplied the requested amount as capacity.
In src/node115-vault-weight-update/lib.rs BaseLedger::capacity reads the
same source start and position store used by the debit and amount passes.
Transfer::try_admit propagates a stop before checking the request sign.
The original infallible capacity interface uses this same path.

Runtime logs: offline.log shows ELF VA bytes, relative slots, FDEs and
comparison outputs. The static transfer interpreter for
[0x44ae810,0x44af2e1) follows 0x44aec00 via slot 0x64e5078 into
[0x446bdd0,0x446bf59) on the same modeled stack. At 0x446be39 check
the selected row, flag, mode, cap, parameter and owner arguments and
supply all four words from the capped-source instruction evaluator.
0x446be47 stops on a high requirement bit. The overflow edge at
0x446bed5 reports site 0x64765a0 and resumes at the predicate with
a saturated difference. Only negative overflow is possible here because
the subtrahend is nonnegative. The ordinary path reads +0x48 of the
separate reserve row or uses zero on miss. 0x446bf14 clamps signed
then unsigned. Compare the returned word before 0x44aec06 and check
the 0x34 diagnostic and 0x2d rejection before any movement.

Adapted from ledger-transfer, retaining its movement, amount, rational
redistribution and record oracles. Compare ordered diagnostics, aggregate,
four starts, touched membership count, return bits or stop and 96 record
bytes. P denotes the predicate, L a reserve query, s signed position
overflow, D difference overflow and X the rejection diagnostic.

Rustc opt-level 0 and 3 each matched 1536/1536. Skipping the predicate,
rejecting equality, wrapping reserve subtraction, omitting the requirement
and suppressing the difference diagnostic changed 1171, 124, 273, 213
and 46 results respectively. Counts include call order.

Test results: 1536 cases, including 616 settlements, 555 rejections,
24 bounds, 179 division, 160 invalid product and two high requirement
stops. 1171 predicates, 604 reserve lookups, 150 cases with signed
position overflow and 46 with difference underflow. tests.log contains
source and tool hashes and both Cargo profiles. The prior ledger-transfer
replay still matched. Crate-wide cargo fmt --check reports only the
unmodified tests/indexed_amount_vectors.rs. Focused rustfmt passed.

## Reproduce from repository root

    set -eo pipefail
    d=research/work-items/RE-001-node115-vault-weight-update
    for p in capacity-transfer ledger-transfer; do
      PYTHONPATH=tools python3 -uB $d/$p/replay.py | sed 's/ *$//' | diff - $d/$p/offline.log
      sha256sum -c $d/$p/MANIFEST.sha256
    done
    s=src/node115-vault-weight-update
    for profile in '' --release; do cargo test --locked --offline $profile --manifest-path $s/Cargo.toml -q; done
    rustfmt --edition 2021 --check $s/lib.rs $d/capacity-transfer/probe.rs
    python3 -B $d/verify.py

Valid logical rows, successful lazy initialization and returning diagnostics
assumed. Predicate outcomes are varied independently of keys to stress
both arms. Reserve fixtures use u64::MAX as the absent sentinel. Base
rows are present. Aliasing and predicate inputs need not be reachable
from real dispatch. No captured execution, compiled identity, normalization,
registration or gate claim. Next replace the supplied predicate with the
actual eight-address test and exercise missing base rows through admission.
