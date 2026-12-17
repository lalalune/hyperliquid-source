# RE-010 #3925 vaults — source identity and vacant transfers

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
MIT. Base 2ea273f079343f5c613421bd823acd0536d6406e.

## Evidence

Change types: non-ui

Proof of change: capacity-transfer required external membership bits,
a source exemption result and coordination of distinct lookup closures.
Transfer::admit_ledger in src/node115-vault-weight-update/lib.rs now
reads amounts and capped capacity from one BaseLedger and LedgerInputs,
derives all three membership tests, and forwards ordered diagnostics.
The returned admission token feeds settle_ledger on the same fixture.
The reserve table remains a separate lookup.

Runtime logs: offline.log contains static ELF VA windows and outputs.
The replay adapts capacity-transfer. From 0x44aec00 descend to 0x446bdd0,
including the predicate 0x421a520 called via 0x64e5ae8 at 0x446be5d or after the overflow diagnostic at 0x446bf04.
Check its argument and AL on return. Only ordinary sources reach the
reserve lookup at 0x446be78. A miss from 0x4716be0 selects 0x64fda80
at 0x446be1a. Check this pointer and the mode-four arguments, then
evaluate 0x44e9f40 over nonzero fill before passing that memory to
0x3beb980. All four output words must be zero. The caller sees zero
capacity. A request for one rejects before insertion. A zero request
can reach the vacant debit path in 0x447db40 even when the start is zero.
Compare absence versus stored zero, membership count, four starts,
aggregate, diagnostics, reserve visits (L), stops, return bits and two
48-byte records. Movement uses the base-movements evaluator with a
canonical key after checking the caller's actual argument.

## Reproduce from the repository root

    set -eo pipefail
    p=research/work-items/RE-001-node115-vault-weight-update
    d=$p/source-key-transfer
    s=src/node115-vault-weight-update
    PYTHONPATH=tools python3 -B $p/key-admission/compare.py | diff - $d/placement.json
    for q in source-key-transfer key-admission capacity-transfer; do
      PYTHONPATH=tools python3 -Bu $p/$q/replay.py | sed 's/ *$//' | diff - $p/$q/offline.log
    done
    rustfmt --edition 2021 --check $s/lib.rs $d/probe.rs
    for profile in '' --release; do cargo test --locked --offline $profile --manifest-path $s/Cargo.toml -q; done
    sha256sum -c $d/MANIFEST.sha256

## Results and limitations

Test results: Rust opt-level 0 and 3 each match 2304/2304 cases.
831 settled and 971 rejected for capacity. 30 bounds checks, 206 zero
divisors, 256 invalid products and 10 high requirements stopped earlier.
Of 512 missing sources, 244 accepted zero and materialized the row, 236
rejected one without inserting and 32 stopped before capacity. The 1802
predicate calls include 64 after difference overflow. 1492 visit the
reserve table and 310 skip it. Disabling exemption, forcing it, changing
the missing contribution to one and suppressing membership on zero
change 310, 1492, 93 and 471 results respectively. The comparisons include
call order. tests.log has tool versions, current hashes and 21 Cargo tests
per profile. placement.json replays both earlier predicate comparisons
against this source. Only the source digest changed.
Both prior replays still match. python3 -B $p/verify.py passed.
make catalogue-check still reports stale shared README.md.

The fixture assumes successful initialization, valid logical tables,
returning diagnostics and two existing weight entries. The reserve probe
uses MAX as absence. Remapped and missing sources are outside the amount
walk. Other cases can alias vault or child. Flags bypass the share test
here. The preceding key-admission packet exercises that test separately.
The combined oracle still uses logical map operations and rational weight
updates. No captured execution, new unique placement or gate claim.
Next resolve the reserve lookup at 0x47171f0 against packed address rows.
