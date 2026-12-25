# RE-009 #3910 storage | Which live restore operation failed?

Linux x86-64 #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working base c529053fd3e00c4a3bcd24c5093a8d863238e4f8. ELF virtual
addresses throughout. Existing node115-db lockfile. Static target
reads and independently compiled Linux fixtures only.

## Reproduce

From the repository root with the locked crates cached, run

    q=research/work-items/RE-009-second-checkpoint-copy-115/live-preflight
    mkdir -p work
    python3 -B "$q/check.py"
    bash "$q/order.sh"
    bash "$q/checks.sh"
    (cd "$q" && sha256sum -c MANIFEST.sha256)

For before.log apply only the tests/restore.rs change to the base and run

    cargo test --offline --locked --manifest-path src/node115-db/Cargo.toml --test restore live_preflight -- --nocapture

## Evidence

Change types: non-ui

Proof of change: The old replay joined two errors into PrepareLive
and returned no caller location. The new fixture blocks a parent with
a file while the historical source is absent. Home creation fails
first. With a usable parent the home is created before source rejection.
Both IO errors have kind NotADirectory. The first retains errno 20 as
its cause. Both diagnostics agree with the existing public command
adapter. Neither reaches a copy, publication or sleep callback.

Inside the 0x44681e0..0x4468b62 FDE, the nonzero result of the
0x44682cf recursive creation call branches to 0x446897c. The wrapper
call at 0x4468984 precedes the load of location 0x648b868 (286:44).
The two mode paths instead call 0x15028f0 at 0x4468379 and 0x4468700.
Both error branches reach 0x446887c with location 0x648b8c0 (291:88).
The directory predicate at 0x1502920 precedes the parent check at
0x15029b7. The adjacent restore-unwrapping and restore-fatal-sites
dumps are reproduced by checks.sh. The file, line and column come
from the relocated records. Names of operations are inferred.

Runtime logs: edges.log checks all four new outcomes in both profiles
and rejects a low-bit change at every byte of the eleven selected
instruction sequences (76 bytes). The public adapter linkage printed
first is a reference. The final 16 debug restore_using instances load
the owner initializer and checked_evm_source through resolved slots.
Absolute build addresses vary. No code mask or byte credit requested.

The order.rs fixture wraps statx only in the rebuilt probe. In order.log
1 denotes live home, 2 historical source and 3 destination parent.
The successful preflight reads each twice. Replacing the parent after
the second source read forces a later ensure_dirs failure. Despite its
message it maps to 291:88 and never calls the copy callback. The third
parent lookup belongs to host recursive creation on an existing file.

## Implementation and limits

DbHome now separates creation from the two operations shared with
backup preparation. Only backup retains the local collision check.
RestoreFailure adds CreateHome, so exhaustive downstream matches need
that arm. The public IO-only preparation helper stays unchanged.
The replay returns the fatal edge as data. The original panic,
unwinding, shell execution, post-crash recovery and full storage
identity remain open. No new dependency, registry entry or gate.
Next check the path and command rendering for live copy failures
containing shell metacharacters against the target word renderer.

Test results: checks.log retains checks.sh output with workspace prefixes,
blank lines and individual passing test names removed. All 174 node115-db
tests passed per profile. The six fatal-site mutations failed as expected.
The existing metadata check rejected 67 redirects. The maintenance replay
verified 25 FDEs and rejected 26 ELF and 16 Rust changes. The publication
trace reproduced records.json. Local host utilities run on temporary
fixtures only. pins.log records old and new SHA-256 values for the ten
live references to the three changed files and all six manifest checks.
The initial make verify passed. The combined tree catalogue check reported
stale research/catalogue/byte-coverage.json, outside this change.
