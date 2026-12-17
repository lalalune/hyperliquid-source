# RE-012 #3921 Initial account for the clearinghouse response

Info API on Linux x86-64 #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 4a6aebd1eec646c45c69311d2a1730c7ab150a85. Independent MIT Rust
in src/node115-position-integer/initial_account.rs. Previously the
response required the first account even on the clearinghouseState path.

## Reproduce from repository root

    p=research/work-items/RE-012-position-integer-115/initial-account
    python3 "$p/check.py" | cmp - "$p/offline.log"
    rustfmt --edition 2021 --check src/node115-position-integer/initial_account.rs "$p/driver.rs"

Temporary rustc rlibs per ../group-writeback/check.py, 2021 edition
except l1_map (2024). No Cargo change. Only synthetic drivers execute.
The transcript includes versions, FDEs, relocations, focused GNU objdump,
body and input hashes, snapshot-response replay and mutation counts.
Unused variable warnings are expected in negative builds.

## Observations

ELF VAs with text file offsets VA minus 4096. Following the route in
RE-001-node115-integration-20261217/info-query-links, 0x297bb9e copies
the 20 bytes at request+24. Success at 0x297bbd4 takes RDX from the
resolver output and RSI from that copy. 0x297bbf2 clears R8 before the
direct call. At 0x2b91fb5 nonzero R8 skips the search and stays in RBP.
Otherwise 0x2b91fd4 searches owner+96 with the copied address. Even
on a hit the lazy state is read. The cold edge saves RAX in R13 and
restores it at 0x2b9255f. The conditional move keeps 0x64fda80 only
on miss. The consumed first ten words follow initializer 0x44e9f40
under the completed initialization premise of ../lookup-response.
RSI receives RBP for all three summaries. The independent quantity call
at 0x2b9207b still takes owner and address.

## Comparison and limits

Three variants of each of 1080 snapshot-response inputs exercise a
final-byte decoy followed by a hit, supplied R8 with only the decoy,
and a miss with only the decoy. Expected rows and first nine lanes
come from that independent Python oracle. Mode four recomputes the
signed saturating sum and capped requirements with no held reserve.
On miss both searches see no rows and the selected timestamp survives.
The driver reports account and reserve reads, omitting diagnostic events.
Valid unique-key snapshots, successful initialization and returning
diagnostics assumed. No hash layout, constructor arithmetic, native
execution, ABI, compiler placement, masking or gate claim. Next resolve
the name and error boundary before 0x297bbf5.
