# RE-005 #3907 · Do invalid integer markers survive nested RPC returns?

Serialization, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 41e4c388d9563d903e6f908d2a73916841465247.

## Reproduce

From root with Bash, Python 3.12, Capstone 5.0.7, rustc and cargo 1.95.0.
Only the local Rust probes execute. Adjacent rpc-tag-output/build.sh
builds the locked offline release twice and compares executables.

    set -eu
    p=research/work-items/RE-005-node115-serialization-behavior-emulation/rpc-marker-exits
    bash "$p/../rpc-tag-output/build.sh"
    python3 -B "$p/replay.py" work/i3907/rpc-{a,b}/probe >work/i3907/markers.log
    cmp "$p/offline.log" work/i3907/markers.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    cargo test -q --offline --locked --manifest-path src/bincode-fork/Cargo.toml --target-dir work/i3907/test

## Evidence

Change types: non-ui

Proof of change: Previously isolated reader diagnostics and nested enum
errors now meet in a caller-to-reader comparison. ELF VA calls 0x5aac6b2,
0x5aac7d5, 0x5aac941 and 0x5aac9f2 enter 0x5821150. The nested tests
at 0x5aac94e and 0x5aac9ff branch away from enum validation on reader
tag 3. Both return the same three active bytes at response +8 under
outer discriminant 5. Request returns them at +0. RELATIVE slots
0x64e7f70 and 0x64e7f78 resolve to 0x5822490 and 0x5822700.

Runtime logs: [offline.log](offline.log) gives names, raw records,
request (0) or response (1), input hex, mode (Debug, pretty Debug,
Display, alternate Display), one-based failed write or zero, remaining
length, charge, writer status and hex writes. FDE bounds, visited bytes,
source offsets, hashes and controls follow.

## Implementation and comparison

Test results: Both identical Rust builds matched 600/600 traces over
60 inputs. Prefixes include widened zero and one. Charges are 4, 8 or
12 by depth. With 1 or 4 bytes remaining the marker is consumed, with
5 or 9 it stays. fd/fe/ff produce U32 versus U64/U128/Reserved.
Raising the threshold at 0x5821180 changed only the observed cursor.
Changing either type immediate changed its corresponding writer field.
All focused crate tests passed.

## Results and limitations

Five existing producer-side compiled FDEs (1,951 bytes) and seven
formatter-side windows (3,998 bytes) rechecked raw equal with no masks.
The Rust behavior builds are separate. Static replay composes the
record with a synthetic writer and does not prove an actual call to
Debug from the decoder. No new registration, ELF identity or gate.
Next compare truncated integer tails against byte budget precedence.
