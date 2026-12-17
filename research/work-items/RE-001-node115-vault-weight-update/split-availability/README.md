# RE-010 #3925 vaults — split availability through returning diagnostics

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
MIT. Working revision c6dc9f8e5387c8968a035324c13492a583c80c2f.

## Evidence

Change types: non-ui

Proof of change: split balances were supplied. The earlier quantity-source
model stops on signed overflow. src/vaults/src/split/availability.rs now
binds the concurrent BaseLedger::capacity to the actual exemption set and reserve map. It carries mode-four
reports through signed subtraction and the unsigned reserve floor. 52 cases
reach a returning difference diagnostic, including 24 after signed addition
overflow. The separate requirement range failure precedes exemption.

Runtime logs: offline.log contains raw FDE and VA evidence for both split
calls at 0x44af82b and 0x44afb76 via 0x64e5078, the 0x446bdd0 helper
and its eight-address dependency. target.py follows that helper from
entry with the initialized flag, enters the actual 0x3beb980 loop and
0x448b800 conversion in the static instruction evaluator (see sibling
capped-source for their bytes). It hooks both logical lookups and
0x421a520 membership using paired RIP-relative constants from that body.
Reserve is the +0x48 word on hit. Stop and diagnostic calls are hooks.
No captured execution.

Test results: 1024/1024 matched per build, including ordered reports,
520 returns, 72 range failures, 176 product stops, 128 zero divisors
and 128 bounds. Both stores, all eight addresses and single-byte edits
are represented. Inverting sign, exemption or borrow in the evaluator
changed 592, 282 or 402 outputs respectively. tests.log records toolchain,
input hashes and 27 tests per profile. No normalization or byte claim.

## Reproduce at repository root

    set -eo pipefail
    d=research/work-items/RE-001-node115-vault-weight-update/split-availability
    for mode in '' --release; do
      for action in build test; do
        cargo $action --offline --locked --manifest-path src/vaults/Cargo.toml --target-dir work/vault $mode -q
      done
    done
    PYTHONPATH=tools python3 -Bu $d/replay.py | sed 's/ *$//' | diff - $d/offline.log
    sha256sum -c $d/MANIFEST.sha256

Assumes valid logical rows, returning reporters and initialized defaults.
Source miss uses the previously established zero default and is outside
this matrix. Lazy state, container internals, unwind and compiled identity
remain open. No registration or gate requested. Next connect both reads
to the split's live ledger and test the resulting movements.
