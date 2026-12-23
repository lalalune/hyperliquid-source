# RE-012 #11360 | Peer refresh failure to deadline construction

Node runtime and transport, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 0d632b631e1223224b5fa8f5121a95ab67a311db.

## Evidence

Change types: non-ui

Proof of change: rpc-peer-warning stopped before the print call.
Resume there with a scripted normal return. The caller skips release
of the timestamp sentinel and calls 0x5a4b050 on RSP+0x40. For tag
47, table 0x939338 index 1 selects 0x5a4b084. The tail transfer to
slot 0x64df4a0 frees the same pointer with size 88 and EDX zero.
The allocation ledger loses only the diagnostic.

0x5a869dd writes three binary64 values of 5.0 at parent+0x2b0 and
clears bytes +0x338 and +0x340. The call at 0x5a86a25 passes the
third value by address. Its state byte at +0x78 aliases +0x338.
Table 0x938f64 index zero selects 0x5a2f787. The conversion yields
RSI 5 and EDX 0 at 0x5cf2150 via slot 0x64e13a0. RCX points to
the Location for base/src/lu.rs line 75 column 5. The builder
uses clock ID 1 and stores the resulting seconds and nanoseconds
at output+0x60 and +0x68. Stop after return at 0x5a2f8f6.

[Native trace](native.txt) contains ELF VA slot addends, data,
half-open FDEs with SHA-256 and visited instruction bytes.
[Results](frames.log) give case, error, scripted clock pair,
context selector and observed deadline pair.

Test results and runtime logs: [offline replay](offline.log).
36/36 cases reached the stores, including i64::MAX seconds after
addition. Controls on fixture 1 change capacity to 87 (stop before
the mismatched free), substitute 5.25 seconds (nanosecond carry),
overflow signed seconds (0x5cf21b1), or select a context sentinel
of one billion (0x5cf2289). The unselected context has the sentinel
on every normal case, exercising both selectors.

## Reproduce

Repository root, Python 3.12.3 and Capstone 5.0.7.

```sh
set -eo pipefail
q=research/work-items/RE-012-i11360-client-certificate-maps/rpc-peer-deadline
(cd "$q" && sha256sum -c MANIFEST.sha256)
bash "$q/check.sh" | diff -u "$q/offline.log" -
```

## Limits

Prior caller assumptions plus opaque poll context, modeled allocator,
print, clock_gettime and context provider at 0x5cf2b50. No captured
execution, Rust build, byte comparison, masks, registration or gate.
A deadline is established. Actual suspension duration, candidate reuse
and reconnection remain open. Next follow the timer poll and resume
state back into the parent before attributing a retry interval.
