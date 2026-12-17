# RE-005 #3912 action-wire agentSendAsset versus sendAsset

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base cb2c9ab2e5a434de1b101b1dea155d66c6166033. Independent MIT Rust, unchanged Cargo.lock.
Tested source SHA-256

    c2a946324463d728116fe663e291ad099a2a38576f2275dcedace42e8da32052  src/node115-signed-action-four-field/src/string_record.rs

## Evidence

Change types: non-ui

Proof of change: the same comparison on base rejected tag 0xd7
(before.log retains the first mismatch and aggregate). Slot 81 at
0x609720 lands at 0x2bcca76, skips the tag word and calls 0x2409e80
at 0x2bccadb. The eight entries are type, destination, sourceDex,
destinationDex, token, amount, fromSubAccount and nonce. Five spans
use 0x25e8bf0 directly. The sixth pointer/length at payload +128/+136
reach 0x24586c0. The qword at +144 reaches 0x2459630 and then
0x25e9f10. Thus the projection needs 160 initialized bytes including
the tag. Slot 69 (0xcb) uses 193 with signature chain ID and chain
selector as shown in send-asset-spans. Rust now shares the six
descriptor reads and selects the correct count and nonce offset.

Runtime logs: offline.log gives ELF VA, raw instructions (file offset
VA minus 4096), complete inline and borrowed body FDEs, inline helper
FDEs, inner bytes and full delayed SHA-256 per fixture. Static x86
interpretation via type-only-and-schedule/compare.py uses synthetic
pointers and preallocated successful writers. No captured execution.

Test results: 64/64 delayed pairs agreed, 128/128 Rust direct and
delayed results matched (64/128 on base). Both tags use identical
pools across all 32 flag settings. Each position rotates through
0,1,31,32,255,256,257 bytes. Both modes cover ten nonce boundaries.
3264/3264 negative controls passed including short records, high tag,
underflow, past-end, address overflow and lengths above u32 at every
position. Invalid inputs are rejected by adapter policy. tests.log
records 25 passes per profile including every short agent extent.

## Reproduce

From repository root with assertions enabled. Versions in offline.log,
probe built by wei-record-dispatch/check.py with rustc --edition=2021 -O.

    p=research/work-items/RE-005-node115-delayed-action-wire
    d=$p/agent-send-asset
    python3 "$d/compare.py" | diff - "$d/offline.log"
    for opt in '' --release; do cargo test --locked --offline --manifest-path src/node115-signed-action-four-field/Cargo.toml $opt; done
    (cd "$d" && sha256sum -c MANIFEST.sha256)
    for script in string-record-bodies/check_strings.py usd-send-withdraw/replay.py spot-send-time/replay.py send-asset-spans/compare.py type-only-and-schedule/compare.py delayed-native-dispatch/compare.py; do
        python3 "$p/$script" | diff - "$p/${script%/*}/offline.log"
    done

No compiled comparison, masks, allocation failure or relocation
closure and no gate request. Next trace the single-string variants
and check which share a serializer across different type literals.
