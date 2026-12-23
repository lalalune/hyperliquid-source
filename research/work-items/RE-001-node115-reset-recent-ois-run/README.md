RE-001 node #115: timed bucket runner reset_recent_ois (0x4229fe0)
==================================================================

Linux x86-64 artifacts/node/115/hl-node, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Owner foundation (owners.tsv: lead, inlined-location), like the other BucketDecision::run windows of
[RE-001-node115-foundation-bucket-run](../RE-001-node115-foundation-bucket-run/README.md).

**Result.** One complete function, 1,608 bytes: the rebuilt body is equal to 0x4229fe0..0x422a628 in every byte
outside its 41 relocation fields (1,445 bytes raw-equal). Every relocation leads to the node's destination
(verify.py checks all 41; six constant-pool loads are compared by content). One window registered:
node115-foundation-reset-recent-ois-run-4229fe0 in research/byte-windows/foundation-reset-recent-ois-run.json.

Observations (from the binary)
------------------------------
- Three direct callers, 0x2be608b, 0x54b09bb and 0x54bcffb. Each loads the 16-byte guard name reset_recent_ois from 0x453d80
  just before the call (0x2be6014, 0x54b0944, 0x54bcf84). The address of 0x4229fe0 is never stored.
- The inlined work reads three captured pointers: last (12-byte NaiveDateTime), now (NaiveDateTime) and a map whose
  small form is a VecDeque of 16-byte rows and whose large form is a BTreeMap (cap niche i64::MIN). It computes
  last + duration_from_seconds(60.0) with the saturating nanosecond conversion and NaiveDateTime::MAX on overflow,
  then: if that sum is earlier than now, nothing happens; otherwise the map is dropped and replaced by an empty one.
- Observer path: MAP 0x64efc58, Once vtable 0x6484010 (shim 0x4230b00, call_once_force 0x42285d0), lookup 0x3704070,
  record 0x1547530, the same as the gas_auction_restart runner 0x422cff0 of the parent packet.

Source
------
[probe.rs](probe.rs) is the parent packet's probe with one more callback, recent, and the repository's own
src/node115-base (bucket_guard/timed.rs, time::Sample, l1_map::L1Map):

    if (Sample(*last) + 60.0).0 < *now { return; }
    *ois = L1Map::default();

The map's key and value types are not known; L1Map<u64, u64> fixes only the 16-byte row and the drop shape.
The data behind the rows (what recent OIs are) is not established here.

Build devices (not claims about the node source)
------------------------------------------------
- collect_ois, a second never-inlined consumer of BTreeMap<u64, u64>, makes rustc inline the tree drop
  (the dying_next loop) as #115 does (device from shared findings). Without it the runner is 1,475 bytes (with the >= spelling).
- The comparison spelling decides the operand order of the last field compare; see offline.log for the other
  spellings tried (1,526 / 1,475 / 1,641 bytes, and one 1,608-byte variant with a swapped cmp).

Not equal / not claimed
-----------------------
- The panic Location used by record (0x64840b8) is data: the node has base/src/bucket_guard.rs:118:21, the probe its
  own timed.rs path. The relocation leads to the right object; its contents differ.
- Callees are not credited here. Exception tables and unwind are not compared in this packet (bulk unwind run covers
  matched windows). No gate changes.

Replay
------

    p=research/work-items/RE-001-node115-reset-recent-ois-run
    python3 $p/verify.py                      # stored body and records against the target
    python3 $p/verify.py --build NEW_EMPTY_DIR # rebuild (cargo/rustc 1.95.0, offline) and require the same result
    python3 tools/run_tests.py --only tests/test_reset_recent_ois_run_115.py

base/ holds a small workspace with its own Cargo.lock that builds node115-base with the release profile of the
probes (overflow checks on); the parent's map-helpers lockfile no longer resolves with --locked. Output: offline.log.
