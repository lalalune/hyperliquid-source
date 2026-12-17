# RE-001 #3925 vault membership search on node #115

Linux x86-64, base b7afab26968638c5f50e58fd5f8796fe725a398a.
Target SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Change types: non-ui. MIT.

## Proof of change

The base-movements packet left nonempty tree traversal open. In
src/node115-vault-weight-update/lib.rs, Movement::membership_site now
locates the vacant leaf and insertion index or reports a hit before the
row update. BaseLedger::apply still uses a logical BTreeSet. The new
packed lookup is independently callable on detached storage. The crate
uses std and local amount.rs for indexed balances, conversion and row
defaults. No new dependency or change to amount arithmetic.

## Observations

offline.log records actual .eh_frame extents, selected instruction bytes
and xrefs. Transfer 0x44ae810 calls debit through 0x64e7170 at 0x44aed93
and credit directly at 0x44aeddd. Both read context+0x128 and +0x130.
At 0x447dc63 / 0x4472fc3 the zero-extended word at node+0xe6
bounds comparisons from +8 in steps of 20. Slot 0x64dfb50 resolves to
memcmp. Equality branches to 0x447dd48 / 0x44730a8 past insertion,
even at an internal key. Positive comparison advances. On a smaller
key or exhaustion the height subtraction borrows at zero, routing
to the insert path with node and index. Otherwise the load at
0x447dce9 / 0x4473049 follows +0xe8 + 8*index and loops.
The null-root path passes a null leaf. Its slot is ignored.

## Test results and limits

Runtime logs: offline.log and rust.log. GNU objdump 2.42, Capstone
5.0.7, rustc 1.95.0. The inherited RE-010 banner comes from the prior
returning-total helper. The repository instruction interpreter evaluates
detached bytes with synthetic occupied bucket, real entry path, stubbed
hash/probe, unsigned byte comparison and recording insert hook. Every
movement must still store +1 or -1. The oracle observes the insertion
arguments or absence of a call. No captured binary runs.

Each optimization level matched 1,030 decisions including root and leaf
hits, all full-leaf gaps and three child edges. A 19-byte Rust mutant
differed 956 times. Initially that mutant hit the root before reaching
a corrupted child. An all-zero probe now forces descent for both widths.
Count 12, null child and absent child storage return None in Rust.
These are detached reader safeguards. Valid sorted nodes and correct
height are assumed. No claim about malformed native input, deeper test
coverage, insertion, rebalancing, allocation, unwind or compiler identity.
No masks or registerable byte windows. No gate changes.

## Replay from repository root

    set -eo pipefail
    q=research/work-items/RE-001-node115-part-vaults-05-proof
    s=src/node115-vault-weight-update
    export CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR=$PWD/work/v5-target
    make doctor
    python3 -B "$q/verify.py" | sed 's/ *$//' | diff - "$q/offline.log"
    for opt in '' --release; do cargo +1.95.0 test --offline --locked -j 2 $opt --manifest-path "$s/Cargo.toml" -q; done
    (cd "$q" && sha256sum -c MANIFEST.sha256)
    make verify

Doctor reported analysis ready and exact rebuild unavailable. Both Cargo
profiles passed 18 unit and 6 integration tests each. Full repository
tests and integration checks remain with the reviewer.
