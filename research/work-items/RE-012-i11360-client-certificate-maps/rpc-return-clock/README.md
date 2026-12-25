# RE-012 #11360 | B2 diagnostic return and elapsed time

Transport and node runtime, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 9bbe12e704818fe38b4be69315c6c913d300ec25.

## Evidence

Change types: non-ui

Proof of change: rpc-request-result stopped at ELF VA 0x5a6bb7b.
[Trace](native.txt) lists exact FDE ranges (end exclusive), hashes
and visited instruction bytes through ret at 0x5a6bc94. Also included
for context are the two input saves and the call at 0x5a85a2c.
The +0x78 stack slot holds the incoming output pointer. The result
spans 72 bytes there. BPL supplies the tag and R13 supplies capacity.
The other 63 bytes pass through stack copies including overlapping
four-byte moves for bytes 1 through 7. Owner bytes d79/d7a/d80/d88
finish at 0/1/1/1. The 20-byte timing result at stack +0x2a0 is
separate and never read again on this return.

Test results: [frames.log](frames.log) gives zero-based prior case,
diagnostic, scripted seconds/nanos, observed backward flag, magnitude
seconds/nanos and raw returned record. All 36 match the saved record
with intact adjacent sentinels. Flipping R13 bit zero after the stack
save breaks all 36 comparisons. The backward path recurses at
0x5c8429d and flips the flag. Six time pairs include one-nanosecond
differences in each direction and second borrowing.

Runtime logs: [offline.log](offline.log) compares against independent
Rust Duration arithmetic. No masks or captured execution.

## Reproduce

From repository root with Python 3.12.3, Capstone 5.0.7, rustc 1.95.0
(default debug flags, std only).

```sh
set -eo pipefail
q=research/work-items/RE-012-i11360-client-certificate-maps/rpc-return-clock
(cd "$q" && sha256sum -c MANIFEST.sha256)
bash "$q/check.sh" | diff -u "$q/offline.log" -
```

## Limits

Reuse the prior interpreter and its modeled allocation, drops and
cleanup boundaries. Shift its stack to accommodate saved registers
and a synthetic return frame. Seed previous time (10,500), call
clock_gettime through its checked GLOB_DAT slot 0x64e1248 with a
scripted successful reply for clock 1. Mark bytes 1..7 and 56..71
with distinct values and retain the previous 24-byte marker. Their
meaning and initialization remain unknown. No timing failure path,
compiled identity, registry window, interoperability or gate claim.
Next follow both callers through their tag switches.
