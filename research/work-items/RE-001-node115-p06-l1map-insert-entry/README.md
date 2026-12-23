# L1Map vacant-entry insert, eight out-of-line copies (#115)

Foundation utilities #3906. Target: Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

## Result

Eight #115 functions, 1,395 bytes, are equal to post-ThinLTO functions of the harness outside their relocated fields
(1,323 bytes equal before masking). Each is one complete .eh_frame FDE. All eight are base code
(base/src/l1_map, VacantEntry::insert_entry) and are registered under foundation without a dependency tag.

| #115 start | Bytes | Key and value layout of the harness copy |
|---|---:|---|
| 0x2424ce0 | 175 | 20-byte key, 32-byte value (align 8) |
| 0x3f19e60 | 167 | 20-byte key, 12-byte value (align 4) |
| 0x3f19f10 | 141 | 16-byte key, 8-byte value |
| 0x3f19fa0 | 135 | 8-byte key, 8-byte value |
| 0x3f1a030 | 285 | 176-byte key with 20 niche values in its first word, 128-byte value |
| 0x3f1a150 | 164 | 8-byte key, 176-byte value |
| 0x2424c30 | 164 | 8-byte key, 160-byte value (added 2026-12-23) |
| 0x4da8390 | 164 | 8-byte key, 160-byte value (added 2026-12-23) |

The function takes a vacant entry (Small: ring, index and key; Large: std tree vacant entry), inserts the value, and
returns the occupied entry. Small calls VecDeque::insert_mut, Large calls the std tree VacantEntry::insert_entry.
In #115 each copy has exactly one direct caller and is still not inlined into it.

## What is and is not shown

- Source shape. #115 returns the tree result through a stack temporary and both arms end in the same three stores
  (the Small arm stores a zero high word). The plain form in src/node115-base/src/l1_map.rs writes the tree result
  straight into the return slot and gives a shorter body. The harness form in harness/src/l1_map.rs (the result is
  assembled in an Option local and unwrapped at the end) gives the #115 bodies. This shows a source that compiles
  to these bytes, not the original text of base/src/l1_map.
- Build devices. The harness keeps insert_entry out of line with inline(never) and takes its address, and adds three
  further users of the std tree entry per layout so the std insert_entry is not inlined. In #115 these are separate
  functions; the devices only reproduce that.
- Types. Keys and values are layout stand-ins. The bodies depend only on size, alignment and niche. Real type names
  are not shown.
- Callees. census.py checks that every call lands on a #115 function start. callees.py compares each #115 callee
  with the harness callee: 7 of 16 are equal outside relocations; the other 9 (callees of 0x2424c30, 0x4da8390, 0x2424ce0 and 0x3f1a030,
  and the tree insert of 0x3f19f10) differ in length, as expected when the stand-in types or unit split differ.
  Those callees are already registered by other packets as the same std functions.
- 2026-12-23 (#3906, foundation-p03): the [u64; 20] layout was added for 0x2424c30 and 0x4da8390 (memcpy of 0xa0
  bytes, 8-byte key). Their #115 std callees are 402 and 282 bytes against 315 and 251 in the harness, so the #115 value
  type is not [u64; 20] in every respect (only the insert_entry body is shown equal). offline.log has both clean builds.
- The harness also rebuilds L1Map::entry and std helpers that equal windows registered earlier by other packets; they
  are not credited here (not_selected in census.json).

## Reproduce

Toolchain rustc 1.95.0, offline, vendored crates only. offline.log is the raw output of these commands.

```bash
RUSTFLAGS="-Csave-temps -Csymbol-mangling-version=v0" CARGO_INCREMENTAL=0 cargo +1.95.0 build --release --offline --locked \
  --manifest-path research/work-items/RE-001-node115-p06-l1map-insert-entry/harness/Cargo.toml --target-dir "$TMPDIR/pkt"
python3 research/work-items/RE-001-node115-p06-l1map-insert-entry/census.py --verify --rebuild "$TMPDIR/pkt/release/deps"
python3 research/work-items/RE-001-node115-p06-l1map-insert-entry/callees.py "$TMPDIR/pkt/release/deps"
python3 tools/run_tests.py --only tests/test_node115_p06_l1map_insert_entry.py
```
