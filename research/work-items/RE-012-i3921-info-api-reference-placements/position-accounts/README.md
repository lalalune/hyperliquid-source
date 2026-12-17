# RE-012 #3921 Info API multi-account position lookup

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Baseline 8318b331f4ef8eea73e72612f78d030b48867018, component info-api.

## Evidence

Change types: non-ui
Runtime logs: [static FDE disassembly and offline comparisons](offline.log), [regressions](tests.log).
Proof of change: project_isolated previously stopped with AccountIndex on all maps with two or more entries. It now follows the group map through to price bits. The caller at 0x2f065fd passes group +96 and the user. In 0x4716be0 the multi-entry path reads two seeds at map +56 and +64. Call 0x4716c52 targets 0x4717440, which passes 20 raw bytes through 0x45927a0. Two little-endian words plus a length-tagged four-byte tail and three final rounds identify SipHash-1-3.

Call 0x4716c76 passes map +24 to 0x3ee6740. The first two words there are control pointer and mask. The top seven hash bits select candidates in each unaligned 16-byte group. A candidate's masked bucket selects the word at controls minus eight times (bucket + 1). Bounds precede the 20-byte comparison at row +128 with stride 152. Empty terminates only after all candidates, and steps grow by 16. A hit returns the address above the index. The caller rereads it and checks bounds before returning the row. The implementation assumes immutable complete snapshots and reads once.

Test results: 768/768 per opt level 0 and 3. The existing RE-004 static instruction reduction supplies seeds-to-hash expectations. Fixtures place collisions and hits at independently specified group offsets 0,16,48,32 including wrap and a preceding empty. Cases include wrong tags, all key bytes, invalid indices before and after hits, guard, missing bytes and exhausted tables. 512 numeric results include misses. 256 stops include protective snapshot errors. Some layouts violate insertion invariants to distinguish branch order. No claim for target panic behavior or exhaustion. Prior isolated and context suites and 34 focused tests pass.

## Reproduce

From repository root at this packet's commit, with work/ present and Capstone installed.

```sh
p=research/work-items/RE-012-i3921-info-api-reference-placements/position-accounts
python3 -B "$p/replay.py" | diff - "$p/offline.log"
bash "$p/tests.sh" position-isolated/replay position-context/replay
make verify catalogue-check
```

Offline only. Full helper FDE bytes, caller slice (text VA minus 4096), bit flips, versions, input/output and source hashes in offline.log. No new dependencies, native execution, compiled placements, masks or gate requests. Next examine mode-zero accumulation at 0x3beb980.
