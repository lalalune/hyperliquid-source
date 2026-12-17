# RE-010 #3925 vaults — key-derived transfer admission

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
MIT. Working base c21cf4a74811e5fd0d87902320df5c12fc7efb90.

## Evidence

Change types: non-ui

Proof of change: src/node115-vault-weight-update/lib.rs previously took
two policy bits. Transfer::admit_by_address derives both from the vault,
preserving the low-level interface. These pure reads can be eager in Rust.
The target tests negative equity via ELF VA 0x44aeba3 and tests the share
exception via 0x44aec94. No business identity inferred for the constants.

Runtime logs: offline.log records complete FDE bytes for the caller and
both predicates, slots and outcomes. The two 347-byte bodies at 0x421a3c0
and 0x421a520 compare 16 head bytes and four tail bytes with zero extension.
placement.json gives compiler-only hex before and after ordinary PC32
placement. Both independent builds agree. Each object matches 283/347
bytes before placement and 347/347 after resolving all 16 relocations.
The first aligned identical 16-byte value in .rodata supplies S for
S+A-P, A=-4. No masks or instruction edits. Caller slots are checked
against the target, caller code is not matched. First-party alternatives
to existing l1-shared registrations, no new unique coverage. Controller
may retain these as alternate placements only.

Test results: replay.py adapts transfer-admission to send actual keys.
Each of 16 keys and all 160 one-bit changes get a discriminating negative
or missing-leader case alongside the original 3072 cases. Rust opt-level
0 and 3 match 5648/5648 through rejection, panic boundary or debit.
Substituting source keys breaks 87 and 92 cases respectively. Byte flips
at all 694 placed offsets and 32 corrupted data vectors fail equality.
tests.log records tool versions, source hashes and 21 tests per profile.
make catalogue-check reports stale shared README.md, left to controller.

## Reproduce from repository root at this increment

    set -eo pipefail
    d=research/work-items/RE-001-node115-vault-weight-update/key-admission
    s=src/node115-vault-weight-update
    PYTHONPATH=tools python3 -B $d/compare.py | diff - $d/placement.json
    PYTHONPATH=tools python3 -Bu $d/replay.py | sed 's/ *$//' | diff - $d/offline.log
    rustfmt --edition 2021 --check $s/lib.rs $d/probe.rs
    for profile in '' --release; do cargo test --locked --offline $profile --manifest-path $s/Cargo.toml -q; done
    sha256sum -c $d/MANIFEST.sha256

Only reconstructed Rust executed. Amounts, capacity and valid collections
are supplied. No whole-transfer identity or gate request. Next join
source-key reserve bypass and missing base rows with ledger admission.
