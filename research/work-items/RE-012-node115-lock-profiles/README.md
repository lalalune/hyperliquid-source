# RE-012 | What does a profiled transport lock count?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3` plus the working tree's
[UTC cadence](../RE-012-node115-ip-admission/README.md).
Scope is net_utils/src/rw_lock.rs. Two ABCI instantiations supply the
caller evidence for this generic transport primitive. All VAs refer to that ELF.

The old [compatibility API](../../../src/net-utils/src/primitives.rs) treated
a 50 ms write acquisition as evidence of a blocked writer. This conflated
three separate measurements. [Rules](../../../src/net-utils/src/rw_lock.rs)
resolves thresholds for acquisition and for a named action. The lock records
the overlap between a read and a pending write. A [shared counter](../../../src/net-utils/src/rw_lock/minute.rs)
records completed calls inside a Tokio runtime. The optional `profiled-lock`
feature selects parking_lot and the runtime counter. The default build
keeps std locks and their poisoning behavior.

## Observed call and data paths

[Replay](replay.py) authenticates the ELF, resolves the selected incoming calls
and RIP-relative data, and saves the raw bytes in [records.json](records.json).
The lock ID creation call at `0x56498df` carries `0x64ab898`, a Location for
line 110 column 14. Locations `0x649ee38` and `0x649ee50` identify lines
125 and 130 at column 37. The two read edges pass through `0x4f24a80`
to `0x4fc0160`. The write edges go through `0x4f152a0` to `0x4fcac10`.

The slow driver at `0x5649680` has two maps. At `0x5649708` and
`0x5649796` the same 48-byte key at `0x92a82b`,
`compute_write/spawn_slow_abci_driver_apply_block`, receives f64 values
0.05 and 0.35. The two paths via slot `0x64e5c00` pass mode 1 at
`0x5649b06` and mode 0 at `0x5649b60`. The formatter behind slot
`0x64eb1a0` selects the five-byte write or four-byte read literal.
Template bytes are at `0x434d59`, `0x434d7d` and `0x432e2d`.

| Observer name | Primary seconds | Secondary seconds |
| --- | ---: | ---: |
| profiled_rw_lock/{lock}/acquire_read_all | 0.025 | absent |
| profiled_rw_lock/{lock}/acquire_write_all | 0.025 | 0.25 |
| profiled_rw_lock/{lock}/compute_read/{action} | 0.02 | 0.5 |
| profiled_rw_lock/{lock}/compute_write/{action} | 0.02 | 0.25 |
| slow driver write with the full key above | 0.05 | 0.35 |

These are inputs to the observer. `0x1548bb0` also calls through `0x64e1008`
and initializes the optional field to absent at `0x1548e12`. The factory
at `0x47721f0` sets the flag at +0x25c, fills the secondary only for writes
and allocates 96 bytes at alignment 8. Vtable `0x64965c8` has method
entries at +32 and +40 for `0x4772530`. There the mode is at +0x58.
The action lookup precedes the lock prefix. Each optional map independently
has a tree search or sorted lookup through `0x476b250`. The hit loads
at `0x4772715` and `0x47728a1` replace the respective defaults.

## Contention and cadence

The constructors at `0x5649bfa` and `0x567c165` put 1,000,000,000 in
the nanoseconds field at +0x128, disabling the time origin. When enabled,
the writer publishes elapsed nanoseconds at +0x118 by exchange at
`0x4fcad22`. It saturates to u64 and reserves zero for no writer.
A negative delta becomes one. The writer takes the lock at +0x6a8
with mask 0x8 or through `0x5bb2440`. It clears the stamp by exchange at
`0x4fcad4d` before applying the callback. A single stamp can be overwritten
by another writer. It does not represent the number of waiting writers.

The shared path tests mask 0x8 and adds 16 per reader, falling back to
`0x5bb1a60`. It measures the callback from `0x4fc0378`, samples the
writer at `0x4fc0486` before releasing the guard, and skips a zero stamp.
At `0x4fc0505..0x4fc0553` the sample in seconds is
`end.saturating_sub(max(reader_start, writer_start)) / 1e9`.
If the reader start is unavailable it uses the writer stamp alone.
An unavailable end contributes zero. The read unlock at `0x4fc059b`
precedes the sample update at `0x4fc0704`.

The search at `0x476f260` distinguishes a name from a file and u32
line number. A 48-byte entry has a 24-byte key and a count, sum and
maximum. `0x4771f70` saturates the count, caps positive infinity at
the f64 representation of u64::MAX and uses maxsd. Elapsed inputs are
finite and nonnegative. The writer unlock at `0x4fcae59` precedes
`0x4fcaf9a`. In `0x47718a0` the cadence tick through `0x154ce40`
runs even with an empty map. A due tick with entries drains the map.

At `0x4fc072a` and `0x4fcafd2` both paths use +0xb20 and slot
`0x64eb1a8`. The callee at `0x4770c90` checks Tokio context, takes
a mutex, then loads UTC. The constructor at `0x5649c35` initializes
width 60,000 ms, bucket 525,600 and count 0. A strictly greater bucket
advances the high-water mark. The helper at `0x4780430` reads the due
byte at +32. On a true value it times the count reset between two calls
to `0x5c842e0` and reports through `0x1547530`. Its input carries
`profiled_rw_lock_increment` and 0.01/0.05 seconds. The caller then
increments saturatingly. Equal and earlier buckets retain the count.

## Rebuild and controls

[The driver](src/main.rs) retains four real entry points. Rust 1.95.0,
LLVM 22.1.2, x86-64 Linux, ThinLTO, overflow checks and 12 net-utils
codegen units produced the following comparisons in two target directories.
Complete .eh_frame FDEs are compared with entire STT_FUNC sections.
The partition choice is experimental. Initial builds with an outlined
mutable guard reloaded the guard after the call. With a shared guard
and Cell, computing the due bit separately still let LLVM reuse the
timestamp slot. Building the timed operation with that bit computed
during construction reproduced the native stack lifetimes.

| Target | Native bytes | Rebuilt bytes | Equal raw | Equal outside masks |
| --- | ---: | ---: | ---: | ---: |
| 0x4770c30 access Display | 94 | 94 | 76 | 74/74 |
| 0x47735c0 core borrowed Display | 19 | 19 | 15 | 15/15 |
| 0x476f480 alloc String Display | 20 | 20 | 16 | 16/16 |
| 0x4770c90 runtime counter | 675 | 675 | 612 | 608/608 |
| 0x47721f0 acquisition factory | 824 | 119 | unequal sizes | unaligned |
| 0x4772530 computation factory | 1,203 | 725 | unequal sizes | unaligned |
| 0x4780430 timed reset | 1,039 | 1,056 | unequal sizes | unaligned |

Zero whole bodies match raw. Two first-party bodies and two sysroot
bodies qualify under relocation comparison. [Source bytes](rebuilt.hex)
include the three failed comparisons. The masks are exactly the four-byte
PC32, PLT32 and GOTPCREL fields plus one seven-byte GOTTPOFF initial-exec
to local-exec relaxation at counter offset 10. Replay separately checks
the TLS displacement -0x1130, each operand, data literals, resolved slots
and method edges. It mutates individual unmasked bytes and operands, and
rejects 1,037 additional changes to selected fields and call instructions.

[Offline log](validation.txt) contains exact commands and results.
With the locked dependencies available locally, run from the checkout.

```bash
packet=research/work-items/RE-012-node115-lock-profiles
CARGO_TARGET_DIR="$PWD/work/transport115/clean" RUSTFLAGS=-Csave-temps \
  cargo +1.95.0 build --release --offline --locked --manifest-path "$packet/Cargo.toml"
python3 -B "$packet/replay.py" work/transport115/clean
cargo +1.95.0 test --offline --locked --all-features --manifest-path src/net-utils/Cargo.toml
(cd "$packet" && sha256sum --check MANIFEST.sha256)
```

[Tests](../../../src/net-utils/src/rw_lock/tests.rs) cover exact and near
keys, independent map variants, disabled tracking, two held reads and
one waiting writer, the reporting boundary, saturation and field sizes.
The minute tests cover no runtime, runtime entry and exit, a shared bucket,
rollback and reset ordering. Only synthetic inputs and the reconstructed
crate ran. No captured program ran and no remote peer was contacted.

### Rechecking the profile during admission reconstruction

The admission regression build was blocked at the computation factory.
The old probe looked up relocation 55, which is absent from the new
1,194-byte STT_FUNC. The two map searches now appear in the function,
and the formatter references moved from 55, 77 and 521 to 61, 86 and
983. The replay accepts these two observed layouts and uses a separate
[inlined record](inlined-records.json) and [object capture](inlined-rebuilt.hex).
It still requires the same formatter identities and all four qualified
functions. The other six object bodies have identical hashes across
both layouts. The computation factory remains shorter than 1,203 bytes.
Three independent target directories reproduced the new capture. See
the [admission replay log](../RE-012-node115-admission-diagnostics/validation.txt).

## Inferences and remaining gaps

The API names, Cell inside the guard and NonZeroU64 for the divisor are
reconstruction choices. Direct guard methods retain local acquisition
counters. Only the closure-based paths measure overlap and completed
calls. The local blocked-writer counter counts reads observing a writer.
The report is returned as a map. The enabled constructor, its period,
full lock diagnostics, scaled observers and serialization into the global
reporting backend remain open. The name and threshold factory is an
independent projection. The shared observer types, dependencies, lookup
tables, caller code and complete net_utils code and data identity remain
unproved. This work leaves the identity gate open.

### Delay recorder replay on December 13

The [delay recorder change](../RE-012-i3911-rwlock-delay-entry/README.md)
at `e34d78474` changed the emitted reset body. The clean offline build at
`d27d6fa9f` failed the historical record comparison. Its first six object
bodies and the four qualified comparisons are unchanged. At `0x4780430`,
the reset body grew from 1,056 to 1,080 bytes against a 1,039-byte target.
Only the source digest, source size and relocation offsets of that last
record changed. All three extent mismatches remain open.

The command above now checks this observed 725-byte compute and 1,080-byte
reset combination against its own [records](delay-records.json) and
[object bytes](delay-rebuilt.hex). The original and inlined captures stay
intact. The [offline run](delay-replay.log) records the two current input
hashes, the original failure and the successful replay with mutation controls.

[Two further clean builds](delay-validation.txt) reproduced the same
records and code. The log includes debug and release tests for the
updated lock. The replay selects the three observed pairs of compute and
reset extents explicitly, so a new layout cannot overwrite an earlier
capture when saving a report.

The lock was refreshed offline on 2026-12-19 (#3911) because
`profiled-lock` now enables rand 0.8.5; see the
[rw-observers rebuild](../RE-012-node115-rw-observers/README.md#rebuild-on-main-2026-12-19-3911-blocker-fix).
With it the build succeeds, but `replay.py` stops at the reset operand
because `MinuteCounter::increment` compiles to 664 bytes on main.

### Partition drift and 14 codegen units (2026-12-19, #3911)

Cause. `minute.rs` and `rw_lock.rs` are not what changed the counter:
`minute.rs` has the same digest as before, and at `d27d6fa9f` (the
December 13 delay replay) the 12-unit build still gives 675 bytes. Main
reached 664 bytes through the net-utils growth imported with the
squashed roots `e9035485ce` and `64667fec4e` (December 17; both build
664 with their own trees). The sampled first-parent commits since then
(`a50dd31166`, `0dd78e967f`, `5d25eee963` and main) also build 664, so
no single later commit is responsible.
The cause is the codegen-unit partition. In the 664-byte body,
`Reset::apply` shares the counter's unit and is internalized: the call
relocates against the local `.text.` section, and the guard pointer is
passed in a register (`mov rsi, rbx` at +0x200). #115 passes the address
of the guard slot (`lea rsi, [rsp+0x40]` at `0x4770e99`), as the
675-byte body does at +0x209 before its external call at +0x20e
(`0x4770e9e`). A third partition gives 671 bytes: Tokio's `CONTEXT` is
then reached through `__tls_get_addr` rather than the initial-exec
`fs:` sequence.

Sweep on main (`3e733c7ec3`, Rust 1.95.0, `--config
profile.release.package.net-utils.codegen-units=N`): 675 bytes for N =
5, 8 and 14; 671 for 7, 9, 20 and 24; 664 for 1 to 4, 6, 10 to 13, 15,
16 and 32. 16 units, used earlier in the rw-observers note below, now
gives 664 too.

Fix. [Cargo.toml](Cargo.toml) now uses 14 units. With it, `replay.py`
passes without `--write` in the delay layout (725-byte compute, 1,080-byte
reset). `delay-records.json` and `delay-rebuilt.hex` are equal byte for
byte, so the four qualified bodies, including the 675-byte counter, are
unchanged. 8 units give the same result. The partition is a build choice, not a
property of #115. Further growth of net-utils can move it again.
None of the records, the verifier or the three extent mismatches changed.

### 8 codegen units after the ip_semaphore.rs restore (2026-12-22, #3911)

[RE-012-i3911-ip-key-cadence](../RE-012-i3911-ip-key-cadence/README.md) restores
`ip_semaphore.rs` to its digest `fe5eb83d…`, from before 92ba9612c0. That moves the
partition again. With 14 units `replay.py` stops with `KeyError: 428` (a 428-byte local
compute). Sweep with the restored source (`--config
profile.release.package.net-utils.codegen-units=N`):

- N = 8 and 17 print the recorded report, including the 675-byte counter and the three
  extent mismatches;
- 9 and 14 give the 428-byte compute;
- 13 gives the inlined compute with the delay reset (1,194, 1,080), an unreviewed layout;
- 10, 11, 12, 15, 16, 18 and 20 stop at a missing relocation in `reference`.

8 units also gave the recorded result on the unrestored main source (see above), so
[Cargo.toml](Cargo.toml) now uses 8. The records, the verifier and the extent mismatches
are unchanged.

### 14 codegen units again after the rate_limiter.rs correction (2026-12-23, #3911)

[RE-012-i3911-rate-charge-replay](../RE-012-i3911-rate-charge-replay/README.md) removes
`canonical_rate_limit_ip` from `rate_limiter.rs`, which this probe also compiles as part of
net-utils. The partition moves once more. With 8 units `replay.py` stops with
`KeyError: 428`. Sweep with this change (`--config
profile.release.package.net-utils.codegen-units=N`):

- N = 14, 15, 16 and 18 print the recorded report, including the 675-byte counter and the three
  extent mismatches;
- 6, 8 and 9 give the 428-byte compute;
- 5, 7, 10, 11, 12, 13, 20 and 24 stop at a missing symbol or relocation.

[Cargo.toml](Cargo.toml) uses 14 again. The records and the verifier are unchanged. One extent
mismatch moved: the rebuilt body for `0x4780430` (1,039 native bytes) is now 1,080 bytes, not the 1,056 bytes in
[validation.txt](validation.txt), which logs the 8-unit build before the correction. It has no byte credit either way.
The 14-unit run after the merge (transport-lead review of PR 17979) is in [validation-14cgu.txt](validation-14cgu.txt).
