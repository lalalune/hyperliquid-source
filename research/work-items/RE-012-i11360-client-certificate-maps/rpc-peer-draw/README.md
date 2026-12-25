# RE-012 #11360 | Which buffered words drive the next peer choice?

Transport and node runtime, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 91b4e9d38353b77997361866965121c35d30b49d.

## Evidence

Change types: non-ui

Proof of change: rpc-peer-shuffle supplied indices at 0x56460ee. Here
the same elapsed poll and ring fixture enters the actual draw FDE
[0x5a8a350,0x5a8a5dc) on each call. [Native records](native.txt)
contain ELF VA ranges with hashes and traversed instructions with bytes.
Given zero lower bound and inclusive upper bound n minus one, the
helper derives n, finds the highest set bit and shifts n left to
align it with bit 63. At 0x5a8a3d0 each little-endian u64 consumes two
u32 positions at handle+0x10, advancing the cursor at +0x110. The
unsigned product with n supplies the proposed index in its high half.
The low half must be strictly below the shifted n. Otherwise the loop
reads another word. This explains how supplied indices stay inside
each shrinking range even though the shuffle checks only original length.

Test results: [offline.log](offline.log) and [runtime logs](frames.log)
show 324/324 Rust comparisons, including 162 single retries. Columns
give length, head, initial cursor, first word, final cursor, outcome,
new head and length, selected value and physical slots. Each ring has
one spare slot. draw.py defines synthetic words and slot labels.
Probe zero, either side of the first rejection, equality, bit 63 and
all ones for lengths 2 through 10. Include odd cursors and reads
finishing at position 64. A Rust mutation accepting equality fails
with identical interpreted target rows.

## Reproduce

Linux x86-64 repository root, standalone rustc and interpreter versions
in offline.log, flags and negative control in check.sh

~~~sh
q=research/work-items/RE-012-i11360-client-certificate-maps/rpc-peer-draw
(cd "$q" && sha256sum -c MANIFEST.sha256)
bash "$q/check.sh" | diff -u "$q/offline.log" -
~~~

Offline static interpretation only. Inherit the prior initialized TLS
fixture and skipped alignment nop. No draw hook, buffer generation,
refill, thread initialization, live peers or captured execution.
Independent Rust built once plus one mutant, no external crates,
machine-code match, normalization masks, registration or gate.
Next trace the empty candidate branch through 0x5a852e0 and its
0x57bb960 refill call.
