# RE-005 #3912 action-wire subaccount and vault records

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 257a94f0ccf58b0679b15fd9b31313920165e06b. MIT Rust, unchanged Cargo.lock.
Tested source

    74b3a0d5d9a17d1e4d15663f7372fde024ab2edbf97b1d0dea3b8e5cf3094f40  src/node115-signed-action-four-field/src/string_record.rs

## Evidence

Change types: non-ui

Proof of change: before.log records zero of 1024 Rust successes on base.
0x2bcbbf0 subtracts 0x86 from the action word. compare.py checks the
signed jump table offsets and exact direct calls. Decimal address offsets
and minimum initialized byte counts below include the tag.

| Tag | Call VA | Serializer VA | Type | Address offset | Minimum |
|---|---|---|---|---|---|
|a5|2bcd207|2914d00|subAccountModify|32|52|
|a6|2bcd92f|240c760|subAccountTransfer|16|37|
|a7|2bcc89c|2919850|subAccountSpotTransfer|56|77|
|b0|2bcdcc7|290c0a0|vaultDistribute|16|36|
|b1|2bcc086|28fe2f0|vaultModify|10|30|
|b2|2bcc7b6|2909df0|vaultTransfer|16|37|

0x2914e6a compares capacity to 1<<63. Equality emits nil at 0x2914e80
without touching poisoned pointer and length. Empty present emits a0.
0x28fe474 and 0x28fe541 compare the first two payload bytes separately
to 2. Each keeps its position even when nil. Direction follows the
20-byte address only for transfers. USD is the first payload qword
passed to 0x25e9f10 after the address and any direction. Spot instead
reads two descriptors at payload offsets 0 and 24 for 0x25e8bf0.

Runtime logs: offline.log records the selected arms, complete inline
serializer FDE disassembly, caller FDE hashes, raw data, inner bytes
and envelope hashes. ELF text file offset is VA minus 4096.
type-only-and-schedule/compare.py uses static interpretation of both
delayed writers and direct dispatch with synthetic pools. No node execution.

Test results: 512/512 delayed pairs agreed across 32 flag settings,
including all nine vault option combinations, three name states and
both directions. Rust matched 1024/1024 direct and delayed outputs.
3392/3392 short, corrupt tag, selector and invalid span controls
rejected by adapter policy. tests.log includes all shorter extents and
28 passes per profile.

## Reproduce

Run from repository root with assertions enabled. Versions in offline.log.
Probe built via wei-record-dispatch/check.py with rustc --edition=2021 -O.

    d=research/work-items/RE-005-node115-delayed-action-wire/account-vault-records
    python3 "$d/compare.py" | diff - "$d/offline.log"
    for opt in '' --release; do cargo test --locked --offline --manifest-path src/node115-signed-action-four-field/Cargo.toml $opt; done
    (cd "$d" && sha256sum -c MANIFEST.sha256)

Only preallocated success paths. No compiled comparison, normalization,
indirect address formatter identity, relocation closure or gate request.
Next isolate createVault's optional fee and descriptor offsets.
