# RE-012 #11360 | Can driver notification interrupt peer expiry cleanup?

Transport, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 12b961d8a151736620a8350637bb20b8c02a0e74.

## Evidence

Change types: non-ui

Proof of change: rpc-connector-expiry supplied successful wake. Here
x86_115 follows the direct call at ELF VA 0x59647b3 through the real
helper 0x475aea0..0x475af7d (exclusive FDE end). Driver+68 contains
synthetic descriptor zero. The helper calls write with an eight-byte
one. It accepts any return except -1, including scripted short counts.
For packed OS errors, 0x475ade0 dispatches via tables 0x7e01a4 and
0x7e01b4. Among errno 1 through 123 only 11 returns AL=13, causing
an eight-byte read into a zeroed word. A successful read or another
11 triggers a recursive write at 0x475af36. A different read error
replaces the write error.

A first fixture updated errno only on __errno_location calls. For
write errno 11 followed by read errno 9 it incorrectly retried.
0x475af14 reads the saved pointer directly. Updating the simulated
cell at each failed import gives 38654705666 at the reporting call,
as predicted independently by model.rs.

Test results: 275/275 Rust comparisons. In 248 cases a packed error
reaches slot 0x64df6a0 at 0x59647e1 before normal close. In 27 cases
execution reaches 0x4ee5380 and continues to 0x5a67157. All end with
the updated length and unlocked driver. [offline.log](offline.log)
records read retry, short write and write retry mutation mismatches.

Runtime logs: [native.txt](native.txt) includes table bytes, FDE hashes
and visited instructions for the driver and three helpers. Surrounding
paths use the sibling expiry packet. [frames.log](frames.log) columns
are starting queue length, three sequential import outcomes (negative
errno or returned count, then default 8), calls with fd and initial
word, report payload or zero, normal close reached, published length
and lock byte. Cases include both adjacent queue lengths, the first
out-of-table errno and two recursive retries.

## Reproduce

From Linux x86-64 repository root with versions in offline.log

~~~sh
q=research/work-items/RE-012-i11360-client-certificate-maps/rpc-connector-driver-wake
(cd "$q" && sha256sum -c MANIFEST.sha256)
bash "$q/check.sh" | diff -u "$q/offline.log" -
~~~

Standalone Rust without Cargo dependencies. Inherits expiry substitutions
except the interpreted notification path. All I/O is simulated. Stops at
error reporting without inferring unwind cleanup or eventual fd state.
No captured execution, byte comparison, normalization, registry or gate
claim. Next follow successful cleanup from 0x5a67157 to peer selection.
