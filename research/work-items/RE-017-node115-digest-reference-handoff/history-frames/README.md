# RE-009 #3923 ABCI history cleanup frame identity

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at 60ec7a248f7f44130c846f712942d8bd621179e3. Static ELF VAs.

## Reproduce

From repository root with work/ present, Python 3.12, Capstone 5.0.7,
binutils 2.42 and rustc 1.95.0. Compile only, no Cargo dependencies.
The two existing layout witnesses use a nonfunctional model allocator.

    p=research/work-items/RE-017-node115-digest-reference-handoff/history-frames
    python3 -B "$p/check.py" | diff -u "$p/results.log" -

## Evidence

Change types: non-ui
Runtime logs: results.log contains the source hashes, exact flags, body
hashes, raw records, PC32 relocations and call-site dispatch.
Proof of change: ../history-iterators and ../demotion-nested left full
frame comparisons open. In both iterator tables the call through
0x64df830 at +0x393 lies in [0x38c,0x399) with cleanup pad +0x3a8
(ud2). The call through the same slot at +0x3a2 has no pad. Four
release calls per iterator precede that protected region. See the
sibling results for complete instruction listings and slot checks.

## Implementation and comparison

Test results: two clean builds per witness agree. Both iterator FDEs
use the tuned O3 witness. Owners use the O2 witness. These are separate
builds. Bind via next wrapper relocations or owner symbols. Recompute
the backward CIE distance at +4, PC at +8 and, where present, LSDA
at +17. The zPLR CIE PC32 at +19 reaches the indirect personality slot
0x64efa28 with RELATIVE addend 0x5cad7b0. No CFI masks.

| Body VA | FDE | Raw equal | Resolved equal | Raw LSDA |
| --- | --- | --- | --- | --- |
| 0x51dfbc0 | 0x132ee58 | 69/80 | 80/80 | 20/20 |
| 0x51dda90 | 0x132eb88 | 70/80 | 80/80 | 20/20 |
| 0x57db080 | 0x1378280 | 65/76 | 76/76 | 36/36 |
| 0x57d86d0 | 0xf94628 | 49/56 | 56/56 | absent |

Single-bit changes at every frame, CIE and iterator table byte fail
equality. The O3 iterator witness emits both owners at the expected
text extents but fails both CFI comparisons. Base make verify passed.
make catalogue-check reported stale research/catalogue/byte-coverage.json
before these additions. No generated file changed.

## Results and limitations

Four resolved frame matches, zero raw FDE matches. The four previously
unmatched text bodies remain unmatched. No new registration or gate.
Personality implementation and dynamic behavior remain open. Next
check the outer deque and its guard against their emitted CFI.
