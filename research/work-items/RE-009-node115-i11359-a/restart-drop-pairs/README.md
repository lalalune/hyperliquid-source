# RE-009 #11359 · Compare both restart child destruction paths

ABCI / storage, Linux x86-64 node #115, artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base f96499133b158d90fc34803047be896dec19dc52. Static observations.

## Evidence

map-presence establishes the owned child at stack +0x38 and the duplicate
jump to 0x1b4600b. RE-009-i3923-state-rmp-result identifies the peer
reader. RE-002-node115-perpdex-owner-drop compares the outer layout
against Rust stand-ins. This check follows the actual paired callees.

At 0x1b4600e and 0x4badfbe, the non-null saved pointer goes to 0x18802e0
and 0x4854da0 respectively. Both callers then pass that pointer with
size 0x27a8 and flags zero via slot 0x64df4a0. Its RELATIVE addend
0x635de30 enters a size test. Unsigned size above 0x1000 skips the
small allocation handling and jumps via 0x635ded0 to 0x635c6d0.
This is a shared release path on normal return, before testing tag 9.
No inference about allocator internals is needed.

## Implementation and comparison

offline.log gives ELF VAs, half-open FDE bounds, SHA-256s, raw counts
and paired instruction bytes for external references. RX offset is VA
minus 4096. Both 3451-byte drops agree on 3174 bytes without masks.
Compare every decoded external rel32 and RIP disp32 including identical
encodings, removing only those four bytes from instruction comparison.
Require identical RIP destinations and exact internal branches. Treat
distinct external branch destinations as new obligations. Stop at the
first failure per pair. Keep an aligned pair only if every obligation
recursively survives elimination. Static matches permit equal register
calls without identifying their runtime values. No LSDA comparison.

225 of 290 visited pairs align locally. Four have unequal extents, two
differ in code and 59 stop at data. Only 13 survive recursively, including
3 of 45 distinct unequal direct destination pairs. In particular the
0x120-stride child at 0x1880370 and cleanup at 0x1880e7b both pair
0x22fb890 with 0x5b0baa0 (1078 vs 554 bytes). Matching owner layouts do
not establish identical child code. Synthetic single-bit changes to stride,
slot displacement and local exit are rejected separately.

## Reproduce

Repository root with make fde-index populated, Python 3.12.3,
Capstone 5.0.7 and GNU readelf 2.42. Only offline file reads.

~~~sh
p=research/work-items/RE-009-node115-i11359-a/restart-drop-pairs
python3 -B "$p/pairs.py" >work/i11359pairs
cmp work/i11359pairs "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

No new Rust build, source window, registration or gate. Target-to-target
only. Checkpoint application and certificate validation remain open.
Next test whether relocated data records at 0x642fba8 and 0x64a36e8
have the same contents and referent.
