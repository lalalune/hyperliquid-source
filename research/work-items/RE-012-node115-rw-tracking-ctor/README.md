# RE-012 · Issue #3911 · rw_lock tracking constructor 0x4771dc0 and its builder 0x567bc40 (421 + 259 B, relocation-qualified)

- **Component:** transport (net_utils/src/rw_lock.rs, profiled read/write lock writer-overlap tracking)
- **Target:** node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301, FDE 0x4771dc0..0x4771f65
- **Toolchain:** rustc 1.95.0, release, thin LTO, overflow checks on (off for the hashbrown package),
  model crate 48 codegen units, tikv-jemallocator global allocator, linked with --emit-relocs.

## Result

| node FDE | function | bytes | raw-equal | relocation fields |
| --- | --- | ---: | ---: | ---: |
| 0x4771dc0..0x4771f65 | Tracking::new(name: &str) | 421 / 421 | 359 | 17 |
| 0x567bc40..0x567bd43 | ProfiledRwLock<T>::with_tracking(self) -> Self | 259 / 259 | 232 | 9 |

with_tracking is: self.tracking = Some(Tracking::new(&self.name)); self. Its unwind pad stores the
new value and then drops the whole lock (0x5626340): that is Rust's drop-and-replace assignment. The inlined
drop of the old tracking frees the delay map and then calls the DailyLiner glue (0x5635ef0), which matches
the declaration order Report { by_reader, stream }. The builder calls 0x4771dc0 through a GOT slot in both
binaries (calls_constructor in records.json).

Constructor details:

The committed workspace builds a function of the same extent (421 / 421 bytes). All 359 bytes outside
the 17 relocation fields are equal; the 62 differing bytes all lie inside those fields
(relocation_qualified, tools/byte_progress.py compare). The relocation offsets, kinds and addends are
taken from the rebuild's own .rela.text (--emit-relocs), not from node bytes. The LSDA call-site
tables are equal. The 17 fields bind one-to-one to 12 distinct node referents, including:

| field | rebuild referent | node referent |
| --- | --- | --- |
| GOT call | boundary::utc_now | slot 0x64e0990 -> 0x1629690 |
| direct call | std Timespec::now | 0x5c842e0 |
| fmt fn | <&T as Display>::fmt | 0x47735c0 |
| template | blocked_writer/profiled_rw_lock/{} | 0x4491ed (bytes equal) |
| GOT call | alloc::fmt::format_inner | 0x141e3a0 |
| GOT call | boundary::start | 0x1546700 (node115-base streams start / DailyLiner) |
| constant | empty RawTable (ctrl -> 16 x 0xff, 0, 0, 0) | 0x64965a8 (contents checked in both) |
| direct call | hashbrown RawTable::drop | 0x4763a50 |

## Observations (from the node bytes)

- 0x4771dc0 has no direct callers; its only reference is GOT slot 0x64eb1b0, called from 0x567bc40,
  a generic by-value builder that drops any old tracking and installs the new 0x108-byte value at
  +0x28 of a 0xb28-byte lock (None niche: Instant nanos == 1e9 at +0x128).
- The drain 0x47718a0 (uncovered, 1305 B) takes &mut {DailyLiner +0, delay map +0xb0, FlushGate +0xd0}
  and calls FlushGate::tick 0x154ce40 through slot 0x64e0008, so the gate is inside the mutex.
- LSDA: the empty map is live across format_inner and the stream constructor, not across Timespec::now.

## Inferences (supported by the rebuild, not proven unique)

- Tracking { origin, writer, samples: Mutex<Samples { report: Report { by_reader, stream }, gate }> }.
  The declaration order sets the store order; rustc still places the mutex first in memory.
- The gate is created empty and ticked once at construction; the inlined first tick only stores the
  current time, which is why the time stamp is split into an i32 date and an i64 time.
- The map is an operand temporary and the formatted path a statement temporary, so the unwind path
  from 0x1546700 frees the map before the path.
- hashbrown is a dependency built without overflow checks and without inline-more; its drop stays out
  of line and nounwind, so no terminate pad is emitted.

## Unknowns and stand-ins

- boundary/ holds link-time stand-ins: utc_now (12-byte NaiveDateTime layout), start (0xb0-byte
  DailyLiner layout with a leading String, whose capacity niche puts the stream first in Report), and
  the tick slow path due(). Their bodies are not compared.
- The model's FlushGate copies the node115-base field layout; the real base FlushGate has no public
  constructor that sets last, so whether node115-base exposes such a constructor is unknown.
- The map key/value types (ReadSite, WriterDelay: 48-byte entries) follow src/net-utils; the hasher
  type is unknown (any zero-sized hasher gives this body).
- The lock is a repr(C) layout stand-in: the name String at +0x10, the optional tracking at +0x28 and
  0x9f8 more bytes, 0xb28 in all (read from 0x567bc40 and its drop glue 0x5626340). The real field list and
  T are not reconstructed; the lock drop glue is not compared.
- The DailyLiner stand-in follows the drop shape of 0x5635ef0 (record writer, directory, registration guard
  with a cross-crate Drop). The harness drops one more DailyLiner, as the node does at many sites, so that
  glue stays shared, and it calls with_tracking through a pointer. The node reaches it from one call in the
  2364-byte function 0x5a6bfb0, which does not inline it.
- hashbrown is built with allocator-api2 (its Global deallocate tests for a zero size, as in the node).
- src/net-utils/src/rw_lock.rs still has the older Tracking shape; this packet does not change it.

## Reproduce

    p=research/work-items/RE-012-node115-rw-tracking-ctor
    for t in work/tr/rtp1 work/tr/rtp2; do
      RUSTFLAGS='-C link-arg=-Wl,--emit-relocs' CARGO_TARGET_DIR=$t cargo +1.95.0 build \
        --manifest-path $p/Cargo.toml --offline --locked --release
      python3 -B $p/check.py $t
    done
    python3 -B -m unittest tests/test_transport_rw_tracking_ctor_115.py
    (cd $p && sha256sum -c MANIFEST.sha256)

offline.log records these commands and outputs, plus the variant sweep that led here (negative results
included). The node artifact was read statically; no captured program or network service was run.
No gate changes: transport identity stays open.
