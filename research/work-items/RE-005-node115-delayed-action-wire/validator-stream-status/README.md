# RE-005 #3912 action-wire — validator stream and status records

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base 8b762307a1b220282e7b60fea8e3c6e28ad97497. Independent MIT implementation
30cbfe2eaa3eaba11b6e6f0fc1130f429d732ef5697fdb3244f24563eea37306  src/node115-signed-action-four-field/src/string_record.rs

## Evidence

Change types: non-ui

Proof of change: slots 22 and 23 at ELF VAs 0x609634 and 0x609638
select validatorL1Stream (0x9c) and validatorL1Status (0x9d). Both
arms skip the eight-byte tag. The call at 0x2bcda88 reaches
[0x2916b10,0x2916c96), which emits riskFreeRate in named mode
and passes pointer and length from action +16 and +24 to 0x25e8bf0.
The call at 0x2bcddad reaches [0x2bc9200,0x2bc93dd). After the optional
key v, 0x2bc92c6 compares the byte at action +8 with 1. The other
branch writes nil at 0x2bc9328. The present path formats 20 bytes
from +9 with capacity 42 and trim disabled via [0x64e4d08] at
0x2bc92f3. See sibling builder-fee-address for relocation to 0x2eabb50.
The adapter accepts only selectors 0 and 1. The target branch by itself
does not establish the valid domain of malformed native records.

The 96 writer pairs cross 32 flag combinations with text, absent and
present status. Lengths include 31/32 and 255/256. Valid direct and
delayed results rose from 0/192 to 192/192. All 800 controls rejected
including high tags, short records, invalid selectors and overflowing
or unavailable spans. Next trace validatorL1Vote at 0x290f3d0.

Runtime logs: offline.log includes raw bytes, .eh_frame bounds, call sites,
wire outputs and outer SHA-256 values. Text VAs minus 4096 give file offsets.
The calls at 0x27559fb and 0x2755d56 pass the nested record at +16 to
0x2bce570 and 0x2bcbbf0 respectively. Inputs are synthetic. Invalid spans
or tags test safe adapter rejection only.

Test results: before.log retains the original summary and first assertion
from compare.py against the base source. Both static writer paths agreed.
Two independent optimized probe builds produced identical logs. tests.log
records 76 passes per profile with checkout paths redacted.

## Reproduce

From repository root with unchanged crate lockfile and versions in offline.log.
The packet reuses type-only-and-schedule's static interpreter driver,
account-vault-records/probe.rs and wei-record-dispatch/check.py
(rustc --edition=2021 -O). Only reconstructed Rust runs.

    p=research/work-items/RE-005-node115-delayed-action-wire/validator-stream-status
    python3 "research/work-items/RE-005-node115-delayed-action-wire/validator-stream-status/compare.py" | diff - "research/work-items/RE-005-node115-delayed-action-wire/validator-stream-status/offline.log"
    for opt in '' --release; do cargo test --offline --locked --manifest-path src/node115-signed-action-four-field/Cargo.toml ; done
    (cd "research/work-items/RE-005-node115-delayed-action-wire/validator-stream-status" && sha256sum -c MANIFEST.sha256)

Preallocated successful writes only. No allocation failure, compiled Rust
byte comparison, masks, helper or relocation closure, or acceptance gate.
