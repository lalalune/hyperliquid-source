# RE-010 #3925 vaults — reserve rows in transfer admission

MIT. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on c4697423844be94ef7b0ad8870af19170ea8234a.

## Evidence

Change types: non-ui

Proof of change: source-key-transfer supplied an optional scalar and
reserved MAX for absence. Transfer::admit_indexed now uses a seeded
ReserveIndex including genuine MAX values. The lazy source lookup
runs only after the earlier guards. The Rust projection preserves the
0x70 stride, key at +0x58 and withheld word at +0x48. Other value bytes
remain opaque. No fallback allocation on miss.

Runtime logs: offline.log gives static ELF VA disassembly and results.
Follow 0x44aec00 through slot 0x64e5078 to 0x446bdd0. At 0x446be78
pass the actual owner+0xa8 and key to the evaluator for 0x47171f0.
The base evaluator cannot decode the shift at 0x45928ca, so the
amount evaluator shares its heap with a separate stack for the nested
lookup including hash 0x4717440, writer 0x45927a0 and probe 0x3ee6af0.
Return the pointer to the caller for the null branch or load at
0x446be86. Use the decoded sign and unsigned branches at 0x44aec06
and 0x44aec12 to classify the result. Entry ranges checked against
FDEs. No captured execution.

Test results: 1024/1024 at each optimization level, 436 admitted,
242 rejected, 225 negative and 121 bucket bounds stops. Includes
protected keys, one-byte neighbors, singleton and empty shortcuts,
tag collisions, deleted lanes, second-group hits and corrupt indices.
Wrong word, zero seeds and short keys change 100, 278 and 152 outputs.
tests.log includes toolchain, source hashes, 22 tests per profile
and parent verification. make verify passed at baseline. Shared
make catalogue-check reported stale README.md.

## Reproduce at repository root

    set -eo pipefail
    d=research/work-items/RE-001-node115-vault-weight-update
    p=$d/reserve-index
    s=src/node115-vault-weight-update
    PYTHONPATH=tools python3 -Bu $p/replay.py | sed 's/ *$//' | diff - $p/offline.log
    rustfmt --edition 2021 --check $s/lib.rs $p/probe.rs
    for profile in '' --release; do cargo test --locked --offline $profile --manifest-path $s/Cargo.toml -q; done
    python3 -B $d/verify.py
    sha256sum -c $p/MANIFEST.sha256

## Limits

Base lookup supplies an existing empty position store. Exemptions use
the decoded pool from split-availability. Earlier guards pass by fixture
construction. No ABI, unwinding, new byte match, masks or gate claimed.
0x47171f0 already has a dependency registration. Next join indexed
admission and settlement on one mutable ledger and test rejected writes.
