# RE-005 #3912 action-wire — cDeposit2 native record

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base 60ec7a248f7f44130c846f712942d8bd621179e3. Independent MIT implementation
68154e9f5cd856f9e33609354ef2230becdd418d1c3c381a0c29dcb3898431a7  src/node115-signed-action-four-field/src/delayed.rs

## Evidence

Change types: non-ui

Proof of change: slot 91 (0xe1 minus 134) at ELF VA 0x609748 leads to
0x2bcbd6f. The arm advances by eight and calls 0x29aa730 at 0x2bcbdd4.
The helper ends at 0x29aa8c1. Its immediate stores spell wei, and
0x29aa7fe loads the first u64 before calling 0x25e9f10. Thus the tag
and one word suffice even at the last table slot. This differs from
0xc4 with chain and nonce. Ten u64 boundary values crossed with both
mode bits gave 0/80 valid results before and 80/80 after. All 280
truncation, high-tag and past-table controls rejected. Next check
the validatorL1Stream descriptor and string length transitions.

Runtime logs: offline.log includes raw bytes, .eh_frame bounds, call sites,
wire outputs and outer SHA-256 values. Text VAs minus 4096 give file offsets.
The calls at 0x27559fb and 0x2755d56 pass the nested record at +16 to
0x2bce570 and 0x2bcbbf0 respectively. Inputs are synthetic. Invalid spans
or tags test safe adapter rejection only.

Test results: before.log retains the original summary and first assertion
from compare.py against the base source. Both static writer paths agreed.
Two independent optimized probe builds produced identical logs. tests.log
records 75 passes per profile with checkout paths redacted.

## Reproduce

From repository root with unchanged crate lockfile and versions in offline.log.
The packet reuses type-only-and-schedule's static interpreter driver,
account-vault-records/probe.rs and wei-record-dispatch/check.py
(rustc --edition=2021 -O). Only reconstructed Rust runs.

    p=research/work-items/RE-005-node115-delayed-action-wire/deposit2-wei-only
    python3 "research/work-items/RE-005-node115-delayed-action-wire/deposit2-wei-only/compare.py" | diff - "research/work-items/RE-005-node115-delayed-action-wire/deposit2-wei-only/offline.log"
    for opt in '' --release; do cargo test --offline --locked --manifest-path src/node115-signed-action-four-field/Cargo.toml ; done
    (cd "research/work-items/RE-005-node115-delayed-action-wire/deposit2-wei-only" && sha256sum -c MANIFEST.sha256)

Preallocated successful writes only. No allocation failure, compiled Rust
byte comparison, masks, helper or relocation closure, or acceptance gate.
