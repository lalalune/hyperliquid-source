# RE-012 · Issue #3911 · Removing sampling from the write profile

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Transport, base `a3b36188d87ce1d2586de20425b261b58850664f`. Linked ELF
virtual addresses, exclusive ends. Static inspection only.

## Which side changes?

The [observer scan](../RE-008-abci-step-observer-x50-115/README.md)
identified a wrapper that clears the sample flag. The
[lock construction](../RE-012-node115-rw-observers/README.md) at
`0x5649b06` and `0x5649b60` constructs write and read in that order.
The copies at `0x5649bb4..0x5649be2` place them at +0x158 and +0x400.
At `0x567bb84` the caller takes +0x158, moves 0x2a8 bytes into the
conversion via `0x567bbac → 0x64eb1c0 → 0x4784750`, then copies the
result back into the same range ending at +0x400. This selects write.

The conversion copies the existing acquisition observer from +0x18,
clears its +0x25c byte at `0x47847a4`, and initializes a fresh mutex.
It transfers the original factory pair into a 16-byte allocation,
installs vtable `0x6497668` and clears the profile byte +0x2a0. The
new site map uses the empty table at `0x6497620` with control bytes
at `0x450150`. The old table is drained and freed on the path through
`0x4784843..0x478490a`. Its 0x278 stride is consistent with the site's
24-byte key and 608-byte observer. The exact key type remains inferred.

The shared call and consuming shim both pass the owned String through
the captured factory's +0x28 slot and clear +0x25c on the returned observer.
The consuming shim also tests the capture's inner destructor at slot zero
and uses the size and alignment for deallocation. These are dynamic
dispatches through the supplied pair. The conversion accepts any such
factory. No particular runtime action string or inner callback is assumed.

## Implementation and comparison

The new `ProfiledRwLock::without_write_sampling` under `profiled-lock`
uses the existing acquisition state, factory and site map types. Its
[profile conversion](../../../src/net-utils/src/rw_lock/profiles.rs)
uses [Observer::without_sampling](../../../src/net-utils/src/ip_semaphore/observer.rs).
The tests cover both shared enable states, populated site maps, acquisition
history, action overrides and suppression of the write-side random draw.
The earlier rw-observers manifest follows the three edited Rust files.
The prior inputs are available at the base revision. Its old comparison
and negative evidence are unchanged.

| FDE start | Role | Raw equal | Equal outside link fields | Fields | LSDA rows |
| --- | --- | ---: | ---: | ---: | ---: |
| 0x4784750 | conversion | 495/552 | 488/488 | 16 | 5 |
| 0x4784980 | Fn and FnMut | 56/56 | 56/56 | 0 | 0 |
| 0x47832b0 | core FnOnce shim | 189/211 | 187/187 | 6 | 5 |
| 0x47835b0 | core mutex drop | 162/188 | 156/156 | 8 | 4 |

The [shard](../../byte-windows/transport-b-write-sampling.json) adds
608 transport bytes and 399 dependency bytes. The separately compared
capture destructor at `0x47837f0` (119/131 raw) is already registered
elsewhere and excluded. All four vtable methods, size and alignment
are checked. The empty table, GOT slots, PLT import, direct calls and
shared destinations are checked by [verify.py](verify.py). The
[records](records.json) retain the original comparison offsets and
each binding. Only four-byte PC32, PLT32 and GOTPCREL fields from
the source link are normalized. [Rust bytes](rebuilt.hex) are unchanged.
There is no twin reuse.

With profiled-lock alone and four net-utils codegen units the conversion
had 552 bytes but the mutex cleanup had 144. With tcp-reports also enabled
the conversion had 558 bytes at four units, 552 at five, six and eight,
and 561 at twelve. Eight reproduces both extents. Partitioning is a
build choice. The compiler profile of the driver is edition 2021,
opt-level 3, ThinLTO, overflow checks and tikv-jemallocator 0.6.0.
The existing net-utils dependency retains its edition 2024 manifest.

The direct cleanup destination `0x4783970` is the daily writer destructor.
Its independently compiled DailyLiner counterpart has 282 bytes versus
360. The callee is uncredited. The outer lock builder at `0x567bb70`,
all transitive helpers, CFI programs, full transport census and identity
remain open. The next comparison needs the outer lock's drop order and
value layout. The selected bodies do not change a gate.

Rebuild on main (2026-12-19). net-utils now pins `serde_json =1.0.152`, so
the original manifest no longer resolved `--locked`. `Cargo.toml` now patches
`serde_json` to `src/global-constants/vendor/serde_json-1.0.152`, and the
regenerated `Cargo.lock` differs only in that version (1.0.154 to 1.0.152).
At origin/main `4d6d4d4bf8` two passes give the same executable (SHA-256
`ea813f2c…`). All five bodies remain equal outside link fields, with the same
sizes, relocation offsets, kinds and LSDA rows. The link layout moved: source
addresses, addends and symbol hashes changed, and the bytes differ only inside
relocation fields. One of those bytes, at offset 495 of `0x4784750`, now
differs from the target, so the raw count is 495, not 496. `rebuilt.hex`,
`records.json`, the three changed window digests in the shard and the two
evidence pins were refreshed together. The previous values are in Git
history. No window extent, owner or credit changed.

## Evidence

Change types: non-ui

Test results: [Offline excerpts](offline.log) include the Rust and Python
checks, two build hashes and the overlap result. From the repository root
with the vendored dependencies and pinned rustc, run

```bash
p=research/work-items/RE-012-i3911-b-write-sampling
bash "$p/rebuild.sh"
cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml --all-features
python3 -B -m unittest -v tests/test_transport_b_write_sampling_115.py
python3 tools/byte_window_overlaps.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: the prior lock API could only initialize both sampled
profiles. The reconstruction preserves the read profile when converting
write. [Corruption controls](../../../tests/test_transport_b_write_sampling_115.py)
cover every unmasked byte, each relocation redirect on either side and
all four function slots.

Runtime logs: [offline.log](offline.log) covers static builds and local
reconstructed tests. Neither captured executable nor the driver was run.
