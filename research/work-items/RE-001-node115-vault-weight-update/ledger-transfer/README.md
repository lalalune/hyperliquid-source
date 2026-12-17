# RE-010 #3925 vaults — transfer admission and settlement on one ledger

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working base 55a191ffe8b04483bdf72c22a0a11766a3972ebe. MIT.

## Evidence

Change types: non-ui

Proof of change: indexed-transfer supplied separate post-credit fixtures.
In src/node115-vault-weight-update/lib.rs BaseLedger::amount reads the
logical base entry, then the held and third indices. Admitted::settle_ledger
changes the same rows between these reads. Both settlement APIs now share
the aggregate stores and weight continuation. The stale-read control restores
the pre-debit starts just for that continuation, retaining all four final
balances. This alone changes 379 results through observable diagnostics.

Runtime logs: offline.log records VA bytes and FDE checks. In transfer
[0x44ae810,0x44af2e1), slot 0x64e7170 and direct call 0x44aeddd
reach the two writers in sibling base-movements. Their stores precede
the caller stores at 0x44aedac and 0x44aedf5. The static transfer
interpreter checks the keys and amounts and feeds each to that packet's
instruction evaluator. Each result becomes the next start for that key.
The fixture models logical membership as the union of touched addresses.
Set insertion itself uses an empty tree hook per writer.

The call at 0x44aee4c passes the saved initial sum to 0x44ad9e0.
On positive amounts, replay 0x44a9430 through 0x3beba23 with the
changed row+0x48 and unchanged two positions using parameter-amount's
instruction evaluator. The isolated lookup uses its fixed fixture key
after selecting the logical row. Untouched results reuse that evaluator's
prior output. Signed overflow and rational redistribution use the sibling
child-parameters references. Resume the transfer interpreter for both
record updates. No captured execution or network.

Test results: 1024/1024 matched at rustc opt-level 0 and 3. Compare
return bits or stop, ordered diagnostics, aggregate, four starts, member
count and all 96 weight bytes. 929 returns and 95 pre-debit stops
(23 bounds, 27 division, 45 invalid product). Zeroing the initial sum,
wrapping row arithmetic, suppressing post-credit lookup diagnostics and
skipping children changed 929, 438, 701 and 376 outcomes. The prior
indexed-transfer replay still matched its log. tests.log includes both
Cargo profiles, toolchain, source digests and the stale shared README.md
catalogue failure. No shared files changed.

## Reproduce from repository root

    set -eo pipefail
    w=research/work-items/RE-001-node115-vault-weight-update
    for p in base-movements indexed-transfer ledger-transfer; do
      PYTHONPATH=tools python3 -uB $w/$p/replay.py | sed 's/ *$//' | diff - $w/$p/offline.log
      sha256sum -c $w/$p/MANIFEST.sha256
    done
    for profile in '' --release; do cargo test --locked --offline $profile --manifest-path src/node115-vault-weight-update/Cargo.toml -q; done
    python3 -B $w/verify.py

Capacity is supplied equal to the request. Same-key and child-source
fixtures stress aliasing without claiming upstream reachability. No new
post-credit stops observed with stable positions. Container mutation,
diagnostic internals, unwind and compiled identity remain open. No masks,
registration or gate request. Next derive capacity from the mode-4
0x446bdd0 path using the same source row.
