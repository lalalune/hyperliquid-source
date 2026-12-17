# RE-001 #3906 Foundation JSON timestamp stream handoff

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
base 7caf5967ef2c1f890a401292f20b6e0f2a49d0f7, replay on
39b5b8e000fbede27d23a6a4932e2e5c2a865c59. Independent MIT Rust
src/node115-date-time-display/src/token_stamp.rs.

## Evidence

Change types: non-ui

Proof of change: located-stamp stopped at OtherToken, EOF or scanner
codes. The new caller returns a genuine serde_json result including
positioned errors and leaves the enclosing stream available. It joins
expected_stamp, fixed_items and parse_message with the existing locked
StrRead dependency. There is no Chrono call in the implementation.

Runtime logs: [offline.log](offline.log) covers complete text FDEs
[0x15961f0,0x159632c) and [0x15763b0,0x15766b7), file offset VA
minus 4096. The caller supplies 0x63ff4a0 (see expected-stamp) before
0x15962fd. The 33 rodata entries at 0x467b60 use signed displacements
from that VA. Brackets dispatch tags 10/11 without advancing +40.
The f/t/n arms store each advanced cursor before comparing. Truncation
and mismatches pass codes 5/9 to 0x15766c0. Unknown punctuation uses
10 at 0x1576696, which peeks one byte farther. Numeric dispatch uses
0x1575d40 and slot 0x64e1350. Invalid type construction via 0x64e0900
and position fixup at 0x15766a1 precede the caller fixup at 0x159630f.
See RE-002-node115-json-invalid-peek-link and located-stamp for helper
identity and the already-positioned bypass.

## Reproduce

From repository root with work/ and Capstone 5.0.7 available, run

```bash
set -eo pipefail
p=research/work-items/RE-012-date-time-display-115/token-stamp
python3 "$p/replay.py" | diff - "$p/offline.log"
python3 "$p/compare.py" | diff - <(cat "$p/comparison.json" "$p/test.log")
```

Only local Rust runs. The script builds locked src/node-runtime
dependencies offline with overflow checks and ThinLTO bitcode. It
compiles the harness and reader together with rustc 1.95.0 edition 2024,
-O, abort, overflow checks and LLVM inline threshold 35 to retain
peek_error separately. The vendored Chrono bench cfg warning persists.

Test results: [test.log](test.log) records 956 cursor, position and
message checks from the above branches including every printable wrong
suffix byte and all truncated literal prefixes. Another 8896 comparisons
against Chrono 0.4.38 Deserialize check stream offsets, packed success
words with ELF year flags, or error category, position and message.
These share serde_json 1.0.154 and serde_core 1.0.229. They exercise
the integration, with no independent numeric-parser equivalence claim.

[comparison.json](comparison.json) records two identical object emissions
and a 327 vs 316 byte mismatch. Five candidate relocations agree at
the same offsets using the caller's observed destinations. Shift each
destination by one or flip either FDE's last bit and comparison fails.
Before offset 0x115 only branch displacements at 0x93 and 0xde still
differ after those placements. The compiler duplicates the fix_position
call where the target shares it. No masks, no registration, no gate.
The candidate addresses do not establish callee body equivalence.
[earlier.json](earlier.json) preserves exploratory separate rlib results
313/335 and ThinLTO 471 bytes. The earlier 395-byte located-stamp
projection remains separate. make verify passed and catalogue-check
flagged stale shared README.md before publication. Next resolve the
shared fixup tail and the visitor body at 0x15711c0.
