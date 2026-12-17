# RE-001 #3906 Foundation • BugAlertAck sequence ownership

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
base b53281c03b71644072d4dd6da8e2c8e654e55d2b. Independent MIT Rust
src/node115-date-time-display/src/ack_batch.rs with the ack-record modules.

## Evidence

Change types: non-ui

Proof of change: the preceding record parser consumed one element. The
batch visitor now accumulates an ordered vector, releasing the entire
prefix on failure. [offline.log](offline.log) contains complete ELF text
FDEs (file offset VA minus 4096), instructions and relocation rows.
0x1595fbf checks '['. 0x1596002 supplies the reader and initial flag one.
0x151b21b uses lookahead 0x158f760. Error goes to 0x151b2a5, exhausted
input to 0x151b31d on the successful end indication. An element reaches
0x1596860 at 0x151b253 (see ack-record for type and fields). Its sign-bit
sentinel branches to 0x151b2aa. Only successful records reach the equal
length/capacity test and growth via 0x64e0060. 0x14ca7ed..815 doubles
capacity with minimum four, alignment eight and stride forty. The vector
copy at 0x151b1e0..210 advances length once. On error, 0x151b2c2..315
skips zero capacity locations, frees the others via 0x64df4a0 then frees
40 times capacity bytes when allocated. Landing pads use 0x152c7a0.
The outer decoder calls 0x15767d0 even on visitor error, and fixes
position at 0x159613e. The invalid type vtable at 0x63ff480 selects
0x1529c40 which references the ten bytes at 0x4661c8.

## Reproduce

From root with work/ available run

```bash
set -eo pipefail
p=research/work-items/RE-012-date-time-display-115/ack-batch
python3 "$p/static.py" | diff - "$p/offline.log"
python3 "$p/compare.py" | diff - <(cat "$p/comparison.json" "$p/test.log")
```

Runtime logs: offline.log verifies 17 edges with per-edge displacement
mutations rejected by body hashes. [test.log](test.log) executes only
the separately metered Rust harness. Build uses locked src/node-runtime
offline, rustc 1.95.0 edition 2024 -O, unwind, overflow checks and LLVM
inline threshold 135. Chrono bench cfg warning persists.

Test results: 7131 cases, lengths 0 through 65, alternating owned
escaped and empty locations, bad records at each prefix, truncations,
trailing commas, wrong separators and nonarrays. The harness checks
capacity against the growth instructions, delimiter offsets, order,
error text and category against a Chrono vector, and net live requested
bytes after both results and readers drop. This measures ordinary paths,
without allocator identity, individual free order or panic testing.
Both readers share serde_json. Earlier record tests cover packed dates.

[comparison.json](comparison.json) follows actual unmetered compiler
relocations from reader to visitor to record and grow_one. Two object
emissions agreed. No masks. The 100-byte sysroot grow_one at 0x14ca7e0
matches after PLT32 +0x36 to 0x14cab60 and GOTPCREL +0x60 to 0x64df498.
Either destination plus one or a changed stride fails. This corroborates
existing node115-coll-w12-14ca7e0, with no new registration or gate.
The reader 678/676, visitor 568/501 and record 2164/2643 remain extent
mismatches. The record specialization differs from ack-record's abort
wrapper. No full helper or unwind equivalence. Next isolate the outer
reader's error cleanup and peek_error inlining at 0x1595fb5.
