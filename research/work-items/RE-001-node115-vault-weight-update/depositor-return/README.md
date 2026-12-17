# RE-010 #3925 vaults — newly inserted depositor through mutable lookup

MIT. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on 3338b4a56430fe41e1c69dbda3af0b537ffb5511.

## Evidence

Change types: non-ui

Proof of change: settled-record supplied a post-update map and transfer-output
used occupied rows. Here the static transfer interpreter hands the original
ring to the weight interpreter at ELF VA 0x44aee4c. The latter evaluates
0x44ad9e0 through return including the entry calls at 0x44ae056 and
0x44ae097. Only the backing pointer is rebased between synthetic memories.
The caller resumes with the returned head, length and backing bytes.
Its 0x45578e0 call at 0x44aef49 must find the key before the +8 and +16
adds and final auxiliary copy. The expected records come directly from
this memory after return. No Python creation of the new row.

Runtime logs: offline.log includes original FDE bounds, call and store
bytes, samples and ordered output hashes. Compare Transfer::execute_indexed
in src/node115-vault-weight-update/lib.rs on the same logical inputs.
Check the 36-byte result and all sorted 20-byte keys and 48-byte values.
Physical head, unused space and padding are outside the Rust comparison.

Test results: 540/540 equal at each optimization level, including 360
vacant cases across four head positions and both insertion directions.
Deleting the first auxiliary initialization changed 360, losing the
unsigned addition changed 432, clearing ratios changed 420. tests.log
records tool versions, hashes and 22 passing tests per profile.

## Reproduce from repository root

    set -eo pipefail
    p=research/work-items/RE-001-node115-vault-weight-update/depositor-return
    s=src/node115-vault-weight-update
    PYTHONPATH=tools python3 -Bu $p/replay.py | sed 's/ *$//' | diff - $p/offline.log
    rustfmt --edition 2021 --check $p/probe.rs
    for profile in '' --release; do cargo test --locked --offline $profile --manifest-path $s/Cargo.toml -q; done
    sha256sum -c $p/MANIFEST.sha256

Only independently built Rust executes. Assume returning reports, successful
allocation and in-place temporary growth. Stub value, capacity, post-credit
amount and movement helpers. No children, tree, diagnostic comparison,
unwind, compiled placement, normalization or gate claim. Next connect
the constructor's initial deposit from an empty map.
