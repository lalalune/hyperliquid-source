# RE-012 #3911 | Resume the selected TCP codec without a second charge

Transport, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 487178c72a706daa1813d69563ee45ea2f219c4f. Independent Rust in
src/net-utils/src/tcp.rs and src/node115-owned-frame-send/lib.rs.
Unchanged dependencies and locks.

## Reproduce

Run at repository root with cached dependencies, Rust 1.95.0,
Python 3, GNU readelf and Capstone. No sockets or target execution.

```sh
d=research/work-items/RE-012-node115-owned-frame-send/codec-continuation
python3 "$d/resume.py"
bash "$d/check.sh"
make verify catalogue-check
```

## Evidence

resume.log retains focused instructions from both full FDE decodes.
Text uses ELF VA minus 4096, table VAs equal file offsets. At
0x5ab6d0e..35 length >= 1025 combines with unsigned low-word
(port - 4000) < 65534. Capstone prints the sign-extended immediate
as -2. The flag at +0x308 maps to +0x2e0 of the body passed at
0x5ab6d5e. See sibling pending-body for body selection and drops.

The five signed relative tables at 0x93a0a4..0x93a0f4 resolve all
20 entries to instruction starts within 0x5ab5be0..0x5ab6cdc.
On the nested state-three path the dispatches at +0x2e1, +0x2d8,
+0x2d2, +0x218 and +0x1f8 lead through 0x5ab5d44, 0x5ab5d96,
0x5ab66b2 (assuming normal TLS helper return), 0x5ab6755 and
0x5ab6ae5. The last reloads +0x210 and branches to 0x5ab67b7,
past the lock add at 0x5ab6796. The pointer at +0x208 is reused
for 0x5cdfc90 after testing remaining bytes. The positive count
path subtracts from remaining and advances the pointer. Redirecting
each resume slot to its initial entry fails five destination checks.

## Comparison and limits

Before, write_frame dropped the encoded body before the first write
and had no resumable codec entry (before.log, new test on base).
Now prepare_write passes the selected owner into FrameSender.
Blocking writes use its same cursor, retry Interrupted and preserve
WouldBlock as an error. Polling instead exposes Pending. Flush is
a host adapter operation after the terminal releases. The written
count equals charged bytes only on successful completion.

tests.log filters build paths and keeps results, hashes, warnings
and expected negative controls. Per debug/release profile 18
net-utils tests and 5 sender tests passed plus 8 allocation traces.
The 24 size/port combinations suspend three bytes into the prefix.
A synthetic 4,000,000-byte xorshift input expands under LZ4 and
still sends with marker one across two chunks. Tests check requested
suffixes, totals, decoding, flush and OS error preservation. The
sibling controls detect reversed or missing ownership. These are
static and independent Rust checks. No native readiness, timer,
TLS implementation, error ABI, byte comparison, masks or gate claim.
Next check pending timeout versus socket-ready arbitration around
0x5ab689a and 0x5ab69d5.
