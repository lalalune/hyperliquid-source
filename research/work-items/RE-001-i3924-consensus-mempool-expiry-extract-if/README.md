# RE-001 #3924: btree_map::ExtractIf::next of the consensus mempool 20-second expiry retain (0x239d3b0)

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis and
an independent Rust build only; no captured code runs.

## Result

| Complete FDE | Bytes | Raw equal | Relocation fields | Unwind / LSDA |
|---|---:|---:|---:|---|
| 0x239d3b0..0x239d919 | 1,385 | 1,345 | 10, all bound | CFI equal, no LSDA |

The rebuilt body matches the node outside its ten relocation fields (`verify.py --rebuild --controls`, offline.log).
Every callee is already registered: `duration_from_seconds` 0x15ed960, chrono `NaiveTime::overflowing_add_signed`
0x162a9a0 and `NaiveDate::add_days` 0x16290d0, `RawVec::grow_one` 0x5962460 (GOT) and `remove_kv_tracking` 0x1d62cb0.
The others are memcmp and the `NaiveDateTime::MAX` constant at 0x4679d0, which is compared by content.

## Observations (from the node)

* The only direct caller is 0x2e18686, inside 0x2e157c0..0x2e197f5. The owner table proves that function from its own
  location `node/src/consensus/mempool.rs:516`. The same function calls the sibling 0x239ad30
  (packet RE-001-i3924-consensus-mempool-extract-if-next).
* Map layout: keys are 32 bytes, the values are 0x58 bytes from node+0x168, the length is at +0x532 and the edges
  are at +0x538. The `NaiveDateTime` (12 bytes) is at value+0, and the `Option<(K, V)>` None niche is at value+0x10.
* Predicate: it adds the f64 constant at 0x459b70 (20.0) as seconds through `duration_from_seconds` and a saturating
  chrono add, and keeps the entry when the result is not below `*now`. Otherwise it searches a captured
  `BTreeSet<[u8; 32]>` (len +0x16a, edges +0x170, memcmp of 32 bytes) and keeps the entry if the key is there.
  Otherwise it pushes a 44-byte row onto a captured Vec, with the timestamp at +0 and the key at +0xc, and removes
  the entry.

## Inferences (stand-ins in harness/src/main.rs)

The names are invented, and so is the rest of the value. `Pending` is repr(C) only so that the timestamp stays at
+0 and the niche at +0x10, which is what the node reads. rustc moves the Vec to the front of a repr(Rust) struct with
these fields. The closure copies the key and the timestamp before the test (`let (key, t) = (*k, v.t)`). Without
that copy the body is shorter: in scratch probes, not committed, the frame was 0x118 instead of 0x128. The row is
`(NaiveDateTime, [u8; 32])`; the order `([u8; 32], NaiveDateTime)` stores the key first, unlike the node.
`harness/base` and `harness/support` are copied from RE-010-i3919-exchange-prune-retain-callees (MIT) and give the
same seconds conversion as that packet. `harness/up` instantiates the row `Vec::push` in another crate, so the
harness calls `grow_one` through the GOT, as #115 does. Without it the body is 1,384 bytes with a PLT32 call
(negative control in offline.log, made with `control.py`).

Build: rustc 1.95.0, release, opt-level 3, overflow checks, thin LTO, 16 codegen units, chrono 0.4.38 from
src/node115-base/vendor. The window `node115-consensus-mempool-expiry-extract-if-239d3b0` is registered under
component `consensus` with dependency `rust-alloc`, because the function body is generic alloc code instantiated for
a first-party closure.

Run: `python3 -B research/work-items/RE-001-i3924-consensus-mempool-expiry-extract-if/verify.py --rebuild --controls`
