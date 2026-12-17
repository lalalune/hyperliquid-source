# RE-012 | How does #115 admit an IP, refund a partial acquisition and expire idle entries?

Component `transport`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `043140db1f03cf49f10d462436a5f385ad28abb3` plus the independent
[implementation](../../../src/net-utils/src/ip_semaphore.rs),
[registry-free semaphore](../../../src/net-utils/src/ip_semaphore/packed.rs) and
[tests](../../../src/net-utils/src/ip_semaphore/tests.rs). The bounded result
extends the [provider](../RE-012-node115-permit-provider-wrapper/README.md)
and [registry](../RE-001-node115-ip-permit-registry-lifecycle/README.md) work.
Only static reads of the captured ELF were performed. No live peer, private
fixture or captured executable was used.

## Observations

All addresses below are virtual addresses. [records.json](records.json) holds
the instruction bytes, constant bytes, target body hashes, ELF unwind extents,
28 selected incoming and outgoing calls and 19 relocation bindings.
`replay.py` verifies the file digest before looking up exact FDE starts. The
selected calls include two indirect acquisition sites and three constructors.

| Caller | Constructor | Global | Per IP | Acquisition |
| --- | --- | ---: | ---: | --- |
| consensus_rpc | 0x2afa224 | 32 | 4 | 0x2afa691 |
| gossip_rpc | 0x5a5e3a2 | 16 | 2 | 0x5a60136 |
| gossip_rpc_reserved_parent | 0x5a5e3c6 | 2 | 2 | 0x5a60136 after pool selection |

The input names are RIP-relative UTF-8 slices. The constructor and acquisition
go through slots `0x64e7520` and `0x64e7528`. At `0x47710fb` the constructor
rejects nonzero high three bits of global capacity. It writes double the
capacity at allocation +0x30. It initializes an empty compact map, local
limit, 60.0 second interval and absent date. The debug location points to
`net_utils/src/ip_semaphore.rs`, line 28, column 35. The helper
`0x154c700` issues a counter value, saves its caller location and zeroes
the byte at +0x20 of its 40-byte result. The constructor installs that result
at pool +0x50. Its name registration, metrics allocation and alert state are
only partially understood.

The acquisition at `0x4770f40..0x47710d9` takes the global Arc first. Bit zero
gates closed (error 0), values below two gate exhausted (error 1). Otherwise
a locked compare-exchange subtracts two, retrying with the observed value.
The call at `0x4770fe7` carries pool +8, the IP reference and a code location,
plus pool +0x50, a zero flag and a caller location. Both location references
resolve to line 37, column 51. Successful return writes two owners with
one permit each. On local error, `0x4771044` forwards the error tag and
`0x477106e` returns the global unit via `0x5ce5310`. The unwind edge at
`0x47710c6` calls the 129-byte permit destructor. Its final Arc release uses
`0x64e21f8 -> 0x5ce88c0` and a 56-byte allocation size.

Both branches of the diagnostic wrapper `0x4774c50` call `0x47849c0`.
That helper samples monotonic time before and after the mutex acquisition.
It measures time held from the second sample until after the unlock at
`0x4784b70`. A separate UTC sample at `0x4784a99` feeds `0x154ce40`.
The first sample is saved immediately. The next accepted sample must be
strictly later than the saved timestamp plus the interval. The delay uses
the positive duration path at `0x15eda39`, with nanoseconds capped at
signed 64-bit maximum. Addition failure selects the packed maximum at
`0x4679d0`. The comparison uses signed date then unsigned seconds and
nanoseconds. The last branch at `0x154cfb4` is unsigned below. Equality and
clock rollback both leave the previous baseline unchanged.

When due, `0x4784abd` calls `0x476c260` before looking up the input key.
The ring and tree paths compare the packed word shifted right by one to
the limit at `0x476aefe` and `0x4765ba6`. Fully available entries are
removed. The tree returns to a sorted ring below 32 entries. The lookup at
`0x476bf70` checks the same lower bound, and the missing-key path promotes
at 64. The occupied/vacant helper `0x476fb90` performs the local capacity
check only when creating a semaphore. The second packed-word CAS at
`0x4784b1e` occurs inside the registry lock. The wrapper returns the local
result and discards the trailing two elapsed times.

## Reconstruction and limits

Inferred names and Rust types include `Pool`, `LockSite`, `Registry`,
`L1Map<IpAddr, Arc<Semaphore>>`, `Option<NaiveDateTime>` and the pair of
owned permits. Both backends use the same admission, expiry and rollback
code. The existing public error API identifies the depleted level. With
`tokio-permits`, `try_acquire_owned` retains the two native tags and
independent permits. The default build uses the existing #115 packed-word
step and a standard mutex to keep the node build usable offline without
registry packages. Its ordering, lack of waiter queue and poison recovery
are implementation choices. The diagnostic counter is local to this module.
The disabled-by-default thread-local diagnostic stack is partial. Lock-order
verification, sampling, the metrics sink and complete constructor state
remain unresolved. The conversion is scoped to the observed 60.0 seconds.

The comparison crate compiles the actual module via a path import and keeps
the constructor, native acquisition and diagnostic call as separate roots.
Only the probe remaps the crate source prefix to the observed logical path.
The call at line 37 uses ordinary caller tracking. The replay verifies the
path bytes as well as the line, column and the relocation within the location.
No target instructions or constants were injected into the build.

| Complete FDE | Target bytes | Rebuilt bytes | Raw equal | Equal outside relocations |
| --- | ---: | ---: | ---: | ---: |
| 0x4770f40 acquisition | 409 | 409 | 363 | 361/361 |
| 0x47707a0 permit drop glue | 129 | 129 | 105 | 105/105 |
| 0x5ce88c0 Arc finalizer | 30 | 30 | 27 | 26/26 |
| 0x47710e0 constructor | 1402 | 689 | — | — |
| 0x4774c50 diagnostic wrapper | 603 | 549 | — | — |
| 0x47849c0 local acquisition | 825 | 1973 | — | — |
| 0x476c260 prune | 851 | 682 | — | — |
| 0x154ce40 UTC cadence | 416 | 742 | — | — |
| 0x1629690 UTC read | 261 | 264 | — | — |
| 0x5ce5310 permit return | 988 | 1070 | — | — |

Both builds reproduce [rebuilt.hex](rebuilt.hex) and the full records.
Only three bodies align, 495/568 raw bytes and 492/492 non-relocation
bytes. Zero bodies match raw. The mask covers exactly 19 four-byte x86-64
PC32, PLT32 or GOTPCREL relocation fields at object-provided offsets.
The comparison checks each target independently. Three changed instructions
fail the byte check. Changed location and call displacements survive the
mask and fail the binding check. Queue return and UTC read already have
separate dependency comparisons in the catalogue. The two disagreements
here are preserved without overwriting those results. Only the 409-byte
body adds a first-party aligned window. The measurements give no denominator
for all transport code or data. No progress gate is requested.

## Reproduce

The current comparison uses shared lock tracking. To run the commands
below with the original module and dependency pins, first follow the
[archived build instructions](../RE-012-node115-admission-diagnostics/README.md#earlier-admission-builds).

The commands below describe the earlier implementation. See the
[UTC comparison](../RE-012-node115-utc-cadence/README.md#reproduce)
for the updated module and the previous input. The previous 742-byte
cadence reproduces, with a separate change to the unmatched timed
acquisition. The original comparisons are preserved below.

Use Linux x86-64 at the repository root, Rust and Cargo 1.95.0 (rustc
59807616e, LLVM 22.1.2), GNU binutils 2.47 and Python 3.14.10. The build
used ThinLTO, overflow checks and unwind with the dependencies pinned in
Cargo.lock. Installations need the locked registry packages cached offline.
The probe is compiled only. The Rust integration tests use synthetic data
and local loopback. The comparison is range-limited, with no analysis timeout.

```sh
p=research/work-items/RE-012-node115-ip-admission
export RUSTDOC="$(rustup which --toolchain 1.95.0 rustdoc)"
for d in work/transport115/a work/transport115/admit-b; do
  CARGO_TARGET_DIR="$d" RUSTFLAGS=-Csave-temps cargo +1.95.0 rustc \
    --manifest-path "$p/Cargo.toml" --offline --locked --release --bin ip-admission -- \
    --remap-path-prefix=src/../../../../src/net-utils=net_utils
  python3 -B "$p/replay.py" "$d"
done
export CARGO_TARGET_DIR=work/transport115/check
cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml --all-features
cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml --release --all-features
cargo +1.95.0 test --offline --locked --manifest-path src/node-runtime/Cargo.toml gossip_rpc
cargo +1.95.0 test --offline --locked --manifest-path src/node-runtime/Cargo.toml --test gossip_rpc
python3 -B -m unittest discover -s tests -p 'test_*permit*static.py'
python3 -B -m unittest discover -s tests -p 'test_node115_ip_permit_registry_lifecycle.py'
python3 -B -m unittest discover -s tests -p 'test_*transport*115.py'
```

The shared map and UTC dependencies blocked the existing frozen LZ4 check.
The original reference lock is preserved byte-for-byte as `reference/baseline.lock`
in [the LZ4 packet](../transport-lz4-compress-driver-115/README.md). The
archived-source branch copies that file, and current-source comparisons
use the updated lock. Both `python3 -B research/work-items/transport-lz4-compress-driver-115/compare_blocks.py --baseline`
and the same command without `--baseline` reproduced the recorded 182-row
reports, preserving the original 73 differences and current zero differences.
The TCP poll comparison also reproduced after its lock update.

[Offline output](validation.txt) includes the selected build, test and
comparison logs. Boundary tests cover zero and oversized limits, cleanup on
unwind, independent lifetimes, close after admission, contention, UTC
rollback, equality, one nanosecond past expiry, date overflow, active
owners and both map sizes. The next question is how the measured lock
wrapper passes its sampling state and returns its two duration values
without inlining the two map entry helpers.
