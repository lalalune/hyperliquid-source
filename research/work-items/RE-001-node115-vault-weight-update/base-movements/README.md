# RE-010 #3925 vaults — base movement before aggregate stores

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 276dd695481f1dc6cd911b2133c72ee1464fe204. MIT.

## Evidence

Change types: non-ui

Proof of change: Movement previously stopped at a callback. BaseLedger::apply
in src/node115-vault-weight-update/lib.rs implements logical entry creation,
membership and signed row change for admitted amounts including zero.
See sibling indexed-transfer for the caller edges and RE-010-node115-account-ledgers
for prior independent observations on the DEX leg.

Runtime logs: offline.log includes complete VA disassembly with bytes and
decoded FDE boundaries for debit 0x447db40, credit 0x4472ea0 and entry
0x4717ed0. The occupied path takes the bucket index one word below the
pointer. The vacant path constructs a zero start at stack+0x48 and passes
the key and default to 0x3ec8320. Both paths select a 152-byte row from
the vector at context+0x68. The empty membership tree takes 0x3708fc0
with context+0x128 before the signed SUB/ADD. Returning overflow reports
precede stores at 0x447dd6d and 0x44730cd. The count at row+0x20
is unchanged so neither transition of the +0x110 tree applies.
The amount reader uses the same offset at 0x3beba23 (sibling base-rows).

Test results: Detached instruction evaluation uses the repository risk
interpreter with hash, probe, vacant insertion, set insertion and diagnostic
hooks. No captured execution. Each occupied case also checks count three
against zero. 80/80 row, diagnostic and membership results matched at each
rustc opt-level 0 and 3. Wrapping, reversing debit and skipping zero
membership differed on 15, 32 and 16 cases. tests.log records toolchain,
source digests, Rust tests and static packet checks. Initial catalogue-check
failed on stale shared README.md. No catalogue edits.

## Reproduce from repository root

    set -eo pipefail
    w=research/work-items/RE-001-node115-vault-weight-update
    q=$w/base-movements
    PYTHONPATH=tools python3 -B $q/replay.py | sed 's/ *$//' | diff - $q/offline.log
    for profile in '' --release; do cargo test --locked --offline $profile --manifest-path src/node115-vault-weight-update/Cargo.toml -q; done
    python3 -B $w/verify.py
    sha256sum -c $q/MANIFEST.sha256

Logical set insertion assumes ordinary key equality. Nonempty tree traversal,
allocator effects, unwind and raw compiled identity remain open. No masks,
registration or gate request. Next feed the changed rows to settlement.
