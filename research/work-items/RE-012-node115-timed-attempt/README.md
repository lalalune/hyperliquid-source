RE-012 | How close is the rebuilt timed per-IP attempt to 0x47849c0?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Scope: the FDE `0x47849c0..0x4784cf9` (825 bytes) that the lock-site wrapper
0x4774c50 calls for each per-IP attempt, against `Profile::timed_acquire` in
`src/net-utils/src/ip_semaphore.rs` built by the
[constructor packet](../RE-012-node115-ip-semaphore-constructor/README.md).
Result: **partial**. Same instruction stream after normalization except two
call sites; the extents still differ (818 vs 825 bytes), so the window keeps
no aligned-byte comparison. All numbers come from `offline.log`.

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
* `finish_sample` moved to `Profile` and reads `self.enabled`; it runs
  after the tuple is built.

Residual (unknowns)

* The sampler is a direct call here and GOT-indirect in the node (+1 byte).
  There it lives in another crate, near 0x154ce40. Moving `sample_one_in` out
  of net-utils needs a rand dependency in node115-base (and lockfile updates
  for about 20 packets); not done.
* One terminate pad (6 bytes) is missing after the tuple-drop pad. That
  suggests the sampling step sits in a separately generated body. An
  outer/inner split reproduced the pad but vectorized the conversions
  (83 lines); the source form is unknown.

Regression: the constructor packet records and the lock-site wrapper report
are unchanged (same hashes, written with `--write`). The integration test no
longer calls the removed `IpSemaphore::metric_name`.
