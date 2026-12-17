# RE-001 #3906 Foundation timestamp error word

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
base 4cb6738905798c23972d4ff3976d5becea4ec1fa. Independent MIT Rust
in src/node115-date-time-display/src/owned_stamp.rs.

## Evidence

Change types: non-ui

Proof of change: fixed-items previously supplied a synthetic callback word.
The new endpoint returns the live owner and writes its address into the
16-byte result. [offline.log](offline.log) binds ELF VAs, FDEs, instructions,
relocations and string data. Text offsets are VA minus 4096. Literal offsets
equal VA. The 0x15711c0 error branch calls 0x15b1080 and stores RAX at +8.
0x15b1162 uses 0x64e14f0 to call serde_json make_error at 0x5c53f00
(see RE-002-node115-json-map-reader-link). All seven jump destinations
select messages lacking the nine bytes at 0x945f99. Thus the no-location
path at 0x5c5425c clears both position words. As in parse-message, each
fresh capacity equals length, so 0x5c54296 keeps the message allocation.
0x5c542ae..0x5c542f9 constructs five words, requests 40 bytes, then copies
zero, string address, length, line and column into that allocation.

Runtime logs: offline.log includes pinned compiler, source and oracle hashes,
mutated body controls and results. Static target reads and local Rust only.

## Reproduce

From root follow parsed-record/README.md through the detached locked
Chrono 0.4.38 setup at 032dcdc728070efc9ea050cee973f3eaa17ff1e7.
Reuse its b, p and s variables.

```bash
q=$p/owned-stamp
cp -r "$p"/{fixed-items,parse-message,owned-stamp} "$b/$p/"
cp "$s"/{fixed_items,parse_message,owned_stamp}.rs "$b/$s/"
(cd "$b" && python3 "$q/replay.py") | diff - "$q/offline.log"
python3 "$q/compare.py" | diff - "$q/comparison.json"
```

Test results: 251062/251062 complete results against Chrono and ELF flag
and message tables, including 44296 successes, poisoned error padding,
all five live box words and seven direct kind tests. Kinds 1, 2 and 6
only reached directly. [comparison.json](comparison.json) retains full
compiler bytes and relocations from rustc 1.95.0 edition 2024 -O
-C overflow-checks=yes. Duplicate emissions agree. Reader 119 vs 350
and mapper 253 vs 303 bytes differ in extent. The Rust mapper specializes
the dependency to these messages and calls a separate message producer.
No masks, aligned comparison, registration or gate. Box layout is
toolchain-specific. Allocation failures, unwind and ABI remain open.
Next trace the caller's position fixup after 0x15962c3.
