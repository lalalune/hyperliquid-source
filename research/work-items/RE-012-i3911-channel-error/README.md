# RE-012 #3911 | Which channel errors do tags 0 through 4 represent?

Transport on Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 9a8b13e0d1. All addresses are ELF virtual addresses.
Static analysis and offline Rust tests only.

## Evidence

On the client block send failure path, 0x5a81c46 decrements the count at
+16. At 0x5a81c4b the code stores tag zero on the stack. At 0x5a81cc0 it
pairs the address of that byte with the formatter loaded via GOT slot
0x64eb1b8. The relative relocation resolves to 0x4775560. The template
at 0x44eac4 contains `client block send failed: {}`. This ties the
formatter to the [unbounded sender](../RE-012-i3911-metered-send/README.md).

The complete FDE [0x4775560, 0x47755f0) starts with a byte load and
dispatches through five signed 32-bit offsets relative to 0x7e14a4.
Each destination loads the output object, reads its vtable slot +24
and tail jumps with a static string slice. The next table begins at
0x7e14b8. See [instruction bytes, jump offsets and literals](records.json).

| Tag | Arm | String VA | Message |
| --- | --- | --- | --- |
| 0 | 0x4775573 | 0x7e1623 | Unbounded send error |
| 1 | 0x47755d7 | 0x7e1637 | Oneshot send error |
| 2 | 0x47755a5 | 0x7e1649 | Oneshot recv error |
| 3 | 0x47755be | 0x7e165b | Bounded TrySend error: full |
| 4 | 0x477558c | 0x7e1676 | Bounded TrySend error: closed |

## Implementation and comparison

[Channel SendError](../../../src/net-utils/src/channel.rs) previously
named only Closed. Keep it as the unbounded rejection at tag zero.
The other variant names and Display attribution are inferences. The
test exercises a real closed receiver in the reconstruction and checks
every tag and message. No out-of-range discriminant is constructed.

[check.py](check.py) extracts the enum and implementation verbatim and
retains Display::fmt by address in an unexecuted ThinLTO driver. A plain
non-LTO object called Formatter::write_str through the GOT. Two independent
ThinLTO builds give the same [144-byte STT_FUNC](rebuilt.bin). 120 bytes
agree raw and all 120 outside six four-byte R_X86_64_PC32 fields agree.
All addends are -4. One field addresses the table and five address strings.
For each object table RELA the arm offset equals the addend minus the
entry offset. The checker compares this with the signed target delta
plus table base minus function start. CIE bytes agree. FDE bytes agree
outside the CIE and initial PC references. Neither function has an LSDA.

Changing send to recv in the first oneshot arm merged two arms. The
retained control changes send to sent, preserving every instruction byte
but failing the string check. [Replay output](offline.log) also covers
one bit flip at each code and table byte and both one-byte extent changes.

## Reproduce

Linux x86-64, Python 3.12.3, rustc 1.95.0 (LLVM 22.1.2). From the root
with the locked src/net-utils dependencies available offline, run

```sh
d=research/work-items/RE-012-i3911-channel-error
w=work/channel-error
mkdir -p "$w"
python3 -B "$d/check.py" "$w" >"$w/offline.log"
diff -u "$d/offline.log" "$w/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
CARGO_TARGET_DIR="$PWD/$w/rust" cargo +1.95.0 test --locked --offline -j4 --manifest-path src/net-utils/Cargo.toml --features channels --lib channel
python3 -B research/work-items/RE-012-i3911-channel-send-history/replay.py
python3 -B tools/byte_window_overlaps.py
```

Ten channel tests passed. To repeat registration, add --register to the
checker invocation and run make catalogue. Only this function is claimed.
Concrete destination writers behind the dynamic call, the other four
producer paths and global layout remain open. Next trace bounded
rejections to distinguish the tag 3 and 4 producers. No gate change.
