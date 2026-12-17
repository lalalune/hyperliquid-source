# RE-005 #3912 action-wire unit variants and optional cancellation time

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 61a87d112d6fa6881cc60ea52d7321fb65c213c5. Independent MIT Rust, unchanged Cargo.lock.
Tested input SHA-256

    47d2040d057cea10699764af2c3e902d12f9c2a68785973a77274c891adbc3fa  src/node115-signed-action-four-field/src/delayed.rs
    712e846ab6b85e65ac7140ec88fe49827345804f46089505294dc82f12984f05  src/node115-signed-action-four-field/src/lib.rs


## Evidence

Change types: non-ui

Proof of change: before.log records the missing standalone dispatcher.
The delayed writer now uses that same API, including the existing wei
and string projections. The inline dispatch subtracts 0x86 from the
full tag and uses signed table offsets at 0x6095dc. Slots 0, 5 and 72
(noop, claimRewards, agentEnableDexAbstraction) converge at 0x2bce063.
The unconditional 0x81 store at 0x261094b persists in tuple mode.
Slot 64 (reassessFees) calls 0x29181f0 instead and can emit 0x91.
All four require just eight initialized bytes. Slot 18 (scheduleCancel)
passes +8 to 0x290b200. Its qword controls field count and omission
at 0x290b244. A present time loads another qword at 0x290b28b.
Minimum extents are 16 and 24 respectively.

Runtime logs: offline.log retains ELF VA ranges, FDE hashes, instructions
(code offset VA minus 4096), literal windows, inner bytes and SHA-256
per complete envelope. The prior delayed-native-dispatch packet records
caller xrefs at 0x27559fb and 0x2755d56. Static Python interpretation
uses synthetic records, preallocated output and existing signing model.
No captured execution or chain traffic.

Test results: 192/192 borrowed and inline pairs agreed across 32 flag
combinations and six forms, including all ten integer boundary values
in both modes. 384/384 direct prefixed and nested Rust outputs matched.
832/832 malformed cases rejected (short inner record, high tag byte,
invalid option words). Rejection is snapshot policy. tests.log records
24 passes per profile. Prior 15-tag delayed replay unchanged.

## Reproduce

From repository root with Python assertions enabled, using versions
in offline.log and wei-record-dispatch/check.py (rustc -O --edition=2021).

    p=research/work-items/RE-005-node115-delayed-action-wire
    d=$p/type-only-and-schedule
    python3 "$d/compare.py" | diff - "$d/offline.log"
    python3 "$p/delayed-native-dispatch/compare.py" | diff - "$p/delayed-native-dispatch/offline.log"
    for opt in '' --release; do cargo test --locked --offline --manifest-path src/node115-signed-action-four-field/Cargo.toml $opt; done
    (cd "$d" && sha256sum -c MANIFEST.sha256)

No compiler comparison, masks, relocation closure, allocation failure
coverage or gate request. Next trace agentSendAsset string spans.
