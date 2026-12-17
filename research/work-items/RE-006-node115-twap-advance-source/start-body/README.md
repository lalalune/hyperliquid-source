# RE-006 #3915 TWAP start event layouts and full Rust caller comparisons

Orderbook, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision bcfde0ed22c30b7ce50fb10aef1520e86c1ff005.
Question: how are event time, due time and the tracker handoff related?

## Reproduce

From checkout root. Standalone rustc 1.95.0, Python Capstone and GNU
binutils versions in logs. No linked target code. No Cargo dependencies.

```bash
set -eo pipefail
e=research/work-items/RE-006-node115-twap-advance-source/start-body
w=work/replay-start
bash "$e/run.sh" "$w" | sed '/^$/d' >work/start-tests.log
for f in {narrow,wide}.{hex,json,log}; do diff -u "$e/$f" "$w/$f"; done
cat work/start-tests.log
```

## Evidence

Change types: non-ui
Test results: two identical object builds per variant. Three tests per
variant including both Vec capacity cases, the packed-millis frozen rows
and 2,097,152 comparisons with the independent Euclidean calendar model.
make verify passed. make catalogue-check reported stale shared README.md.
Runtime logs: tests.log (elapsed time varies), narrow.log and wide.log.
The latter include replay of ../start-tracker/check.py with FDE checks,
target bytes and both entry call chains. Fifteen extra mutations per
caller rejected including time arithmetic, stores, branches and calls.
Proof of change: prior tracker reconstruction excluded event construction.
Both Rust models now emit the same first 238 bytes as their respective
complete target functions including the signed year correction, epoch
shift, fractional truncation and clamp. A single 696-byte event failed
the second prologue, allocation stride, copy length and epilogue. Its
separate 712-byte variant resolves all four differences.

## Observed layout and interpretation

| ELF VA half-open | Event | Frame | Detail call | Growth slot and destination |
| --- | ---: | ---: | --- | --- |
| 0x5a10870..0x5a10b05 | 696 | 0x348 | 0x5182b60 | 0x64e5a28 to 0x59630a0 |
| 0x5a10b10..0x5a10da5 | 712 | 0x358 | 0x5182640 | 0x64e4f88 to 0x5962310 |

Input +64 supplies timestamp words retained at event +160 and converted
to nonnegative milliseconds at order +40. Input +76 independently supplies
order +72 and key +8. The tag is 4, the word at event +128 is 1<<63,
and ID and user begin at +152 and +172. Growth precedes the memcpy through
0x64df508. After length increment the tracker handoff follows.
Only written fields are attributed. The detail region, unused tail, map
storage, ownership, helper prototypes and type names are representatives.
Test doubles verify argument flow and call order only. External declarations
stand for unresolved boundaries. This packet is never linked to the node.

## Comparison and controller handoff

Both first-party candidates are extent-mismatch, 667 vs 661 bytes each.
No full raw or relocation-only equality. The JSON records bind each
compiler-only hex file at offset zero, source digest, full body digests,
label and all ten relocation roles. Indirect target values are slot VAs.
No dependency credit, prefix registration, shared registry edit or gate.

Each side decodes to 146 instructions. Outside calls and three zero-based
ordinal spans [62,80), [83,95), [107,116), instructions match byte for
byte and both branches select the same ordinal. Within the spans the
checker follows scalar and vector copies and constants to distinct stack
destinations (104 order bytes, 56 event bytes and 40 key bytes).
This permits store reordering and register differences, assuming distinct
input and stack regions. It does not compare dead registers. At calls
the checker compares symbol role and target address in order. Six Rust
GOTPCREL calls replace direct target calls, adding one byte each. No
bytes were patched. Cleanup and growth addresses are pinned, but helper
semantics, actual link placement, unwind tables and runtime identity are
open. Next recover the two detail writers and their initialized subfields.
