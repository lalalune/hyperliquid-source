# RE-005 #3912 native delayed envelope dispatch

Action-wire on Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision 74743c4119154a6be1c8548fa61eb15ee61d094d.
Independent MIT Rust in src/node115-signed-action-four-field/src,
unchanged Cargo.lock. Tested sources (SHA-256)

b3845560a877bf14e14e788320d0ed9e0bb06b382b90c049c4df0a66ef26b47f  src/node115-signed-action-four-field/src/lib.rs
c2faef19915fb9338e304bc05eb85dba2fe241c71e6994eb75e46fccd86cc3e4  src/node115-signed-action-four-field/src/string_record.rs
5d6f786bee8a244d9b412cefdd8450646863613a40baf4e757561bd80723d5a3  src/node115-signed-action-four-field/src/delayed.rs

## Evidence

Change types: non-ui

Proof of change: before.log retains the missing API error and first
implementation's rejection with fd b9 75 31 in bytes 4..8. Both native
writers compare a dword at +0 (0x2755b6b and 0x2755ee1), then use +8
when present. The caller now preserves that distinction. The borrowed
writer [0x2755900,0x2755c4a) calls 0x2bce570 at 0x27559fb. The inline
writer [0x2755c50,0x275611c) passes +0x10 at 0x2755d03 and calls
0x2bcbbf0 at 0x2755d56. This joins both existing projections for the
nested value bounded by the ID at +0x100. User +0x110 precedes the
action on wire. The ID, frontend byte +0x124 and expiry follow.
0x22ec553 compares the byte at the broadcaster input (+0x125).
Address and Evm data begin at +0x126, so the snapshot adapter needs
314 or 326 bytes respectively. This does not assert a native struct size.

Runtime logs: offline.log records ELF VA instructions (code offsets
VA minus 4096), FDE hashes, sample outputs, versions and newline result
digest. The existing delayed verify.py and named-wire setup supply
synthetic memory, scalar hex feature cache and static x86 interpretation.
Both writers run on each padded fixture with preallocated success buffers.
No captured execution, live data or signing.

Test results: 15 tags times all 32 settings of map, human-readable,
frontend, presence and broadcaster. 480/480 writer pairs agreed.
1440/1440 Rust results matched (minimal, full padded and zero padding).
2880/2880 malformed snapshots rejected (short, low and high selector
bytes within the expiry dword, high nested tag, frontend, broadcaster).
Rejections are adapter policy. tests.log has 22 passes per profile.
The adjacent send-asset-spans replay also remained byte identical.

## Reproduce

Run from repository root on Linux with Python assertions enabled.
The packet uses wei-record-dispatch/check.py to compile the crate
and probe.rs with rustc --edition=2021 -O.

```sh
p=research/work-items/RE-005-node115-delayed-action-wire/delayed-native-dispatch
python3 "$p/compare.py" | diff - "$p/offline.log"
for opt in '' --release; do cargo test --locked --offline --manifest-path src/node115-signed-action-four-field/Cargo.toml $opt; done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

No compiled comparison, normalization masks, helper/relocation closure
or gate claim. Other tags and allocation failures remain outside scope.
Next trace the native noop arm and its map wrapper in array mode.
