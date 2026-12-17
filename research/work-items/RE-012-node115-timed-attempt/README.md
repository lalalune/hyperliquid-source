RE-012 | How close is the rebuilt timed per-IP attempt to 0x47849c0?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Scope: the FDE `0x47849c0..0x4784cf9` (825 bytes) that the lock-site wrapper
0x4774c50 calls for each per-IP attempt, against `Profile::timed_acquire` in
`src/net-utils/src/ip_semaphore.rs` built by the
[constructor packet](../RE-012-node115-ip-semaphore-constructor/README.md).
Result: **relocation-qualified** (not raw-equal). Both bodies are 825 bytes
with the same normalized instruction stream; all 705 non-relocation bytes are
equal and the 30 masked relocation fields (120 bytes) each bind to the #115
target named in `check.py` (`ANCHORS`, constant pool `POOL`). All numbers come
from `offline.log`; the record is `records.json`.

Observations (from the #115 bytes)

* Arguments: RDI the 32-byte result, RSI the profile block (its `enabled`
  flag is read at +0x2a0), RDX the registry mutex, RCX the address, R9B the
  sampling permission. R8 is not used.
* Timespec::now (0x5c842e0) before the lock, after the lock and after the
  unlock. Each interval goes through 0x5c84210 and is converted to seconds
  straight away; `ucomisd` against +inf (0x459010) and `je` keep 0.0 for an
  infinite value.
* Lock (parking_lot fast path, slow path 0x64e01f8 with no timeout), then
  `utc_now` (slot 0x64e0990), then the gate call through slot 0x64e0008, which
  resolves to 0x154ce40. Its arguments are registry +0x30 and the timestamp
  (`FlushGate::tick(&mut self, &NaiveDateTime)` in node115-base). On true the
  sweep 0x476c260 runs. Only then is the 17-byte address copied for the entry
  lookup 0x476bf70.
* 0x476fb90 receives the entry and the address of the limit (registry +0x28)
  and returns the slot. Arc clone and `try_acquire_owned` are inline.
* The result tuple is assembled in the frame before the sampler call through
  slot 0x64e1028 (0x1562120) with 50, and copied to RDI afterwards.
* Cleanup: tuple drop 0x4783880 with its own terminate pad, result drop
  0x4783760, two separate unlock pads each with its own terminate pad.

Source changes (each needed for the measured stream; none is proven to be
the original text)

* The registry gate is `node115_base::cadence::FlushGate` (made
  `with_interval` public) and is checked with a `utc_now()` temporary inside
  `Registry::acquire`. A by-value timestamp argument kept the slot alive and
  grew the frame from 0x98 to 0xa8.
* `Registry::acquire_locked(guard, ip)` consumes the guard, which gives the
  second unlock pad. A generic clock parameter on `acquire` vectorized both
  conversions (83 differing lines), so tests drive the gate state instead.
* `elapsed_secs` uses `is_finite`; `== f64::INFINITY` compiled to a
  branchless `cmplesd`.
* `slot::semaphore_slot` (separate module, so the closure capture stays by
  address) wraps `Entry::or_insert_with`; the entry is a statement temporary.
* `finish_sample` moved to `Profile` and reads `self.enabled`; it takes the
  result tuple by value and returns it, with the tuple built in the argument
  (`return self.finish_sample(allow, sample_one_in, (result, wait, held))`).
  The by-value tuple gives the tuple-drop cleanup its own terminate pad
  (the 6 bytes missing in the 818-byte build); binding the tuple to a local
  first added a 32-byte copy (frame 0xb8 instead of 0x98, 837 bytes).
* The sampler `sample_one_in` is called through a GOT slot in #115 (another
  crate; the slot resolves to 0x1562120). The comparison build takes it from
  the packet crate `observer-layout` under `cfg(node115_observer_layout)`
  (rand added there); the net-utils crate keeps its own definition, so no
  net-utils lockfile changes.

Unknowns

* Which crate and module hold the sampler in the original; only its address
  0x1562120 (near `FlushGate::tick` 0x154ce40) is observed.
* The source forms above are one text that compiles to these bytes, not
  proven original text. Raw bytes differ only in relocation fields, which are
  link-time placements of this test binary.

Regression: the constructor packet records and the lock-site wrapper report
are unchanged (same hashes, written with `--write`). net-utils now also
builds without `tokio-permits` (the registry guard is a cfg type alias;
the previous text named the parking_lot guard on both paths). The integration test no
longer calls the removed `IpSemaphore::metric_name`.
