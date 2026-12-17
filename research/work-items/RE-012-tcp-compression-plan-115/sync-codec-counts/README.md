# RE-005 #3911 | Blocking TCP codec byte accounting

Transport, Linux x86-64 #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Before fixture on 84df54db84cd29504328f349028dc75f4edbc476.
After tests on cb5d87e593b8620018991e97796ff8e5b3479320 plus the changes
hashed in offline.log. No intervening net-utils or parent packet changes.

## Observations

[target.log](target.log) records selected ELF VAs, raw bytes, FDE bounds
for navigation and RELATIVE slots. The two calls through 0x64e7798 reach
0x47855c0. At 0x47855db, 0x47855e4 and 0x47855ed the helper adds RSI and
RDX and increments one count, all wrapping qwords.

* At 0x2b7903f the inclusive unsigned gate compares the body length to
  the maximum. Only flag one sets +0x50. The reader saves body length
  at +0x70 and starts at zero. Equality at 0x2b799f0 reaches dispatch
  even for an empty body. Plain frames branch to 0x2b79b32.
* 0x2b79ace passes that length and the same maximum to 0x477f8c0.
  Fewer than four bytes or a little-endian capacity above the maximum
  take error paths. See [decoder proof](../../RE-012-lz4-decode-115/PROOF.md)
  and [error handoff](../../RE-012-tcp-transform-error-cleanup-115/README.md).
  On success the third result word (+0x10, stack +0x60) is logical
  output length. At 0x2b79b7d it enters R15. Body length goes to stack
  +8. At 0x2b79c3b these become RSI and RDX on the stream +0x20 path.
* The writer's raw arm at 0x2b7a4b2 bypasses the call. Compression adds
  four to the codec count before the allocation clamp. At 0x2b7a696
  stream +0x40 receives original length and selected length before
  the outer u32 test. See [resize and report](../report-before-frame/README.md)
  and [wire construction](../sync-frame-ownership/README.md).

## Implementation and controls

The blocking adapter in src/net-utils/src/tcp.rs now passes the existing
finish_buffer report to the outbound counters. The inbound record uses
the decoded length and header body length. Both exclude the five TCP
bytes and skip plain bodies. The adapter's separate frames field retains
its completed-frame meaning. A failed write can therefore leave more
compressed_frames than frames. Traffic still includes the outer header.

[negative.log](negative.log) retains the debug run (exit 101) with the
new frame_stats tests and base accounting extracted into in-memory
helpers. To reproduce the control on base, add the frame_stats module,
extract write_frame_with with the new optional stats argument, and move
send_bytes' original stats.record after flush there using written as
wire length. Move recv_bytes' original record into read_frame_with
after successful decode using 5 + header.payload_len. Pass None from
unmetered callers. Run the first test command in offline.log. Four of
five failed including 24 vs 19 outbound, 10 vs 5 inbound, 5 vs 0 plain
and debug overflow. The rejection control passed.

[offline.log](offline.log) lists exact root commands and raw results from
Running onward, excluding build chatter and dependency warnings. All
18 selected tests passed per profile. Synthetic controls include an
empty decoded block, output shorter than capacity, both limit failures,
zero-progress write and combined traffic/codec counters in send_traffic.
No sockets or captured execution. Stable 1.97.1 only. Pinned 1.95.0
and repository-wide checks remain with integration. No ABI, timing,
allocation failure, whole-ELF, normalized comparison or gate claim.
A next check is the pre-existing compressor input guard above u32::MAX.

## Static reproduction

From repository root after make index fde-index, with GNU binutils 2.42.
Symbol annotations are elided. No instruction bytes are masked.

```bash
set -eo pipefail
b=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
sha256sum "$b"
objdump --version | sed -n '1p'
objdump -h "$b" | grep ' .text '
grep -E '^0x(2b788e0|2b7a290|477f8c0|47855c0)\b' work/index/node-115-fde.tsv
readelf -Wr "$b" | grep -E '^00000000064e779[08] '
for pair in 2b79038:2b79049 2b791c6:2b791d3 2b79217:2b79236 2b799e9:2b799f6 2b79aa3:2b79af1 2b79b32:2b79b46 2b79b7d:2b79b94 2b79c2a:2b79c41 477f8d9:477f902 477ff84:477ff8f 2b7a2ca:2b7a2fe 2b7a346:2b7a34f 2b7a4b2:2b7a4c4 2b7a583:2b7a5aa 2b7a686:2b7a6be 47855d8:47855f2; do
 objdump -d -Mintel --insn-width=12 --start-address=0x${pair%:*} --stop-address=0x${pair#*:} "$b" | sed -nE '/^ [[:xdigit:]]+:/ {s/ <.*//;p;}'
done
```
