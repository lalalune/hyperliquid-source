# RE-005 #3912 action-wire single string records

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 808adb3d8080e6ccd7d49ae705f64875ffcab95b. Independent MIT Rust.
Tested source

    7693c9824b94a501125a3557d22b658406abd2712c84d884127b9d422711838d  src/node115-signed-action-four-field/src/string_record.rs

## Evidence

Change types: non-ui

Proof of change: before.log retains the baseline failure and 0/256 matches.
The 0x2bcbbf0 qword dispatcher subtracts 134. Each selected arm adds
8 to RSI, then supplies the type literal and calls a distinct serializer.

| Slot | Tag | Call VA | Serializer VA | Type | Key |
|---|---|---|---|---|---|
|6|8c|2bcd6f0|2914380|createSubAccount|name|
|15|95|2bccfc8|290d680|registerReferrer|code|
|19|99|2bcdbe1|240a570|setDisplayName|displayName|
|26|a0|2bcdf78|2408530|setReferrer|code|

All four read payload +8/+16 for pointer and byte count into 0x25e8bf0.
The two code writers store immediate 0x65646f63. The displayName writer
uses overlapping stores at 0x240a636/63a. Only keyed mode emits keys.

Runtime logs: offline.log includes raw arm bytes, full helper FDEs,
VA (text file offset VA minus 4096), literals, direct output and delayed
SHA-256. Static interpretation via type-only-and-schedule/compare.py
checks both delayed callers on synthetic snapshots, successful preallocated
paths only. No captured execution.

Test results: 128/128 paired outputs agreed. 256/256 direct with prefix
and delayed Rust comparisons passed across all 32 flag combinations per
tag, including empty, embedded NUL, 31/32 and 255/256 byte boundaries.
1408/1408 adapter rejections cover truncation, high tag, underflow, end,
overflow and length above u32. tests.log records 26 tests per profile.

## Reproduce

From repository root, Linux x86-64, versions in offline.log, unchanged
Cargo.lock. Probe built with rustc --edition=2021 -O via wei-record-dispatch.

    d=research/work-items/RE-005-node115-delayed-action-wire/name-code-spans
    python3 "$d/compare.py" | diff - "$d/offline.log"
    for opt in '' --release; do cargo test --locked --offline --manifest-path src/node115-signed-action-four-field/Cargo.toml $opt; done
    (cd "$d" && sha256sum -c MANIFEST.sha256)

No compiled comparison, masks, allocation, relocation or full gate claim.
Next check address-bearing subaccount records with optional name.
