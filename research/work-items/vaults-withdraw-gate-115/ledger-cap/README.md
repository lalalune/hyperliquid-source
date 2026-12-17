# RE-010 #3925 · Vault withdrawal availability on the ledger

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base f169e0788fbb9f72dbaf48028c2f4b1295b984f8. Independent MIT Rust
in src/vaults/src/withdraw.rs with existing lock and dependencies.

## Evidence

Change types: non-ui

Proof of change: The original gate needs a supplied available_amount.
evaluate_ledger_withdrawal now derives it from the same ledger as the
gate equity. In results.log the supplied 200000000 control differs on
88/384 cases per build. This measures the effect of supplying a stale
value, not a claim that every external caller was wrong. Both ledger
builds match 384/384. Reversing CMOVL at ELF VA 0x44ac540 in evaluator
memory changes 93 outcomes. tests.log records 29 passing tests per build.

Runtime logs: target.log records bytes, FDEs and relative relocations.
results.log records offline static evaluator results. No node execution.
At 0x44aba41 the gate passes vault, context and copied 20-byte depositor
to 0x44abfb0 via 0x64eaae0. Its own child test at 0x44ab4f6 is full
width. The callee rereads equity and tests a dword at 0x44abfdb.
It checks the same map, multiplies by the fraction, compares the key
at +0xa0 and reserves the leader share (signed-share-product packet).
0x44ac409 follows the first context word. The +0x8c key selects a row
at owner+0x60. 0x44ac532 converts it with selectors 1,1 via 0x64e6d20.
0x44ac53d..0x44ac54d takes the signed minimum then floors at zero.
The Rust helper floors both inputs before their minimum, equivalent
for these signed values. Names and roles are inferred.

## Reproduce

From repository root with versions in target.log run

    p=research/work-items/vaults-withdraw-gate-115/ledger-cap
    bash "$p/target.sh" | diff - "$p/target.log"
    PYTHONPATH=tools python3 -B "$p/replay.py" | diff - "$p/results.log"
    for flags in '' --release; do
      cargo test -q --locked --offline --manifest-path src/vaults/Cargo.toml --target-dir work/vault $flags
    done
    sha256sum -c "$p/MANIFEST.sha256"

The probe uses a tagged position with offset, held credit, signed child
and both leader roles. The evaluator follows both bodies and deque
search from target bytes with tree/deque parity. 232 distinct callee
instructions reached. Lower amount, lookup and conversion hooks supply
the fixture values, checking arguments. The legacy control uses the
retained supplied-input API. Results compare tag or all four success
fields including exact float bits. Assumes valid stable stores, empty
defaults, precomputed unlock time and returning diagnostics. No native
storage fault, diagnostic parity, dispatch migration, compiled identity,
normalization, registration or gate claim. Next resolve the late
0x64e5078 call and its failure ordering.
