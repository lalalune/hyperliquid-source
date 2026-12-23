# RE-012 #11361 · Does arm 66 find the same row as userRateLimit?

Info-api and action-dispatch, Linux x86-64 #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 3e3cea7661face5bfb20f25112f5ae4241fd1eb0. Static ELF VA observations.

## Evidence

Change types: non-ui

Proof of change: [reserve charging](../../RE-007-i3920-dex-registry-reserve-weight)
identified the call at 0x55f5b61. [Dense HTTP](../dense-http) followed
0x2b919bd separately. Here both accessors run over the same synthetic
memory in tools/x86_115.py without lookup hooks or captured execution.

Test results: 99/99 pointer pairs. Empty, singleton hit/miss and 96
suffixes over the same even-first 56-entry table as dense-http. All
57 hits alias at entries + 96 * index + 8. All 42 misses return zero
from 0x4ef4c00 and 0x64fd9b0 from 0x2a8a600. Changing the writer stride
shift or value offset breaks aliasing for suffix 43.

Runtime logs: [alias.log](alias.log) gives raw bytes, ELF FDE bounds,
caller anchors, visited instructions, pointer pairs and all five controls.
Each second PAIR line per function is the corrupted reader comparison.

## Implementation and comparison

Complete writer/reader helper FDEs compared directly within #115.
0x4ecead0 versus 0x2b41610 agrees on 471/471 raw bytes. Hash callers
0x4ef4560 versus 0x2b6e540 agree on 361/363. Probes 0x4eff000 versus
0x26fe6d0 agree on 287/316. Recompute rel32 for the paired call,
four paired 24-byte Location records and unchanged indirect call slots.
Require equal record bytes and equal relocated filename pointers.
All 1150 bytes then agree without masks. One bit flipped per pair
(body, direct call, data displacement) fails comparison.

## Reproduce

From root, Python 3.12.3, Capstone 5.0.7, rustc 1.95.0. Reuses
dense-volume's optimized Rust DefaultHasher fixture with zero map keys.

```sh
d=research/work-items/RE-012-i11361-user-rate-limit-fields/usage-alias
python3 -B "$d/alias115.py" | diff -u "$d/alias.log" -
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Results and limitations

This is target-to-target identity only. No Rust window, registration
or gate. Excludes panic callees, initialization, real state and table
construction. Next follow the optional beneficiary through the reserve
store to the public writer on the same memory.
