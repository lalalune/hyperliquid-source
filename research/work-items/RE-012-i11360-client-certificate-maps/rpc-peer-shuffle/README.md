# RE-012 #11360 | Candidate order after peer timer completion

Transport and node runtime, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base f6d15e32c8453b0f93f509ba661d14196a33e33f.

## Evidence

Change types: non-ui

Proof of change: rpc-peer-poll stopped at 0x5a85306. Continue its first
completed synthetic error with RBX holding the outer frame and R12 equal
to frame+0x250. Replace candidate storage at this boundary. At 0x5a85309
the caller invokes 0x5646050 on four qwords (capacity, storage, head,
length). For each descending index from length minus one through one
the helper supplies (zero, index, byte zero) to 0x5a8a350 and swaps the
two logical four-byte elements after independent wrap corrections.
Interpret this as a Fisher-Yates shuffle with a supplied draw stream.

The caller branches to 0x5a8531c on empty. Otherwise 0x5a854b2 advances
head modulo capacity, decrements length and copies the old front into
frame+0x2a0. Stop before 0x5a854f0. The selected word is opaque here.
[Native records](native.txt) list ELF VA half-open FDEs with full hashes
then instructions and bytes. The incoming jump is included for context.

Test results: [offline.log](offline.log) and [runtime logs](frames.log)
show 1078/1078 independent Rust comparisons. Columns give capacity, head,
length, supplied indices, outcome, resulting head, length, selected word
and all physical slots. Initial slots are the first capacity words of
[0, 4294967295, 16909060, 2147483648, 17]. Every legal draw sequence
through capacity five at every head and length is covered. 15 empty,
957 pop and 106 bounds stops. Inject length or u64::MAX at the first
draw or length after a swap to reach 0x5646172. A second draw equal to
length minus one still succeeds despite exceeding its requested upper
bound. This tests the caller's guard only.

## Reproduce

From repository root with tool versions recorded in offline.log

~~~sh
q=research/work-items/RE-012-i11360-client-certificate-maps/rpc-peer-shuffle
(cd "$q" && sha256sum -c MANIFEST.sha256)
bash "$q/check.sh" | diff -u "$q/offline.log" -
~~~

Static x86_115 interpretation only. Model initialized thread-local loads
at 0x564605e through 0x564607d with a synthetic handle, skip alignment
nop and supply draw returns. Check handle count restoration on success.
Standalone Rust compiled once, no external crates, byte comparison,
masks, registration or gate. Baseline make doctor and make verify passed.
Baseline make catalogue-check reported stale research/catalogue/byte-coverage.json.
No claim for refill, runtime connectivity, or entropy generation.
Next resolve draw reduction at 0x5a8a350 using synthetic buffered words.
