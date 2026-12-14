# RE-012 | Which peer loop consumes the metered channel, and which write deadline applies?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `transport`, base `043140db1f03cf49f10d462436a5f385ad28abb3`
plus the working tree's [metered receiver](../RE-012-node115-channels/README.md)
and [async stream](../RE-012-node115-tcp-stream-polls/README.md).
The new [peer send loop](../../../src/net-utils/src/tcp/peer.rs) and
[paused-clock tests](../../../src/net-utils/src/tcp/peer/tests.rs) are under
net-utils feature `peer-stream`. The caller lives in node/src/connections.rs.
Only the channel poll is a new first-party net_utils comparison here.

## Observations

Addresses are ELF VAs. [Static replay](replay.py) checks the captured digest,
complete FDE bounds, 24 calls, instruction fields, data and four panic
coordinates. [Records](records.json) include raw ranges for both callers.
The two paths share a panic Location at `0x64478a0` for connections.rs
line 292, column 25 and the disabled-branches literal at `0x6057eb`.

| Operation | Caller at 0x2accee0 | Caller at 0x2ad0db0 |
| --- | --- | --- |
| Build boxed ten-second stream | 0x2acf35e | 0x2ad332b |
| Reset disabled mask and construct polls | 0x2ad01a4 | 0x2ad41cc |
| Call 0x2ce0de0 | 0x2ad01f5 | 0x2ad421d |
| Skip peer check when byte +0x11c8 equals 4 | 0x2ad0245 | 0x2ad426d |
| Check through 0x2ae0920 | 0x2ad028b | 0x2ad42b3 |
| First success through slot 0x64e7340 | 0x2ad032c | 0x2ad4354 |
| Saturating increment of +0x1250 | 0x2ad0339 | 0x2ad4361 |
| Write option tag at +0x1288 | 1 at 0x2ad036f | 0 at 0x2ad4397 |
| Store 60.0 at +0x1290 | 0x2ad037a | 0x2ad43a2 |
| Call frame writer 0x2b7a290 | 0x2ad03b2 | 0x2ad43da |
| Release final payload on success | 0x2ad03f0 | 0x2ad4418 |
| Release final payload on write error | 0x2ad0514 | 0x2ad4527 |
| Report disconnect through 0x2d4e730 | 0x2ad0683 | 0x2ad4690 |

Both pass the receiver at +0x11e0 and a reference to the box at +0x1248.
The [unfold seed](../RE-008-lu-unfold-state-115/README.md) persists across
selector calls. The selector calls LocalKey::with at `0x2ce0e67` with
bound two. The key at `0x64c6730` points to `0x5cf32b0`. For each start
order, a closed channel disables only that arm for this selection. The
outputs are 0 with a payload, 0x101 for a tick, 2 for all disabled and
3 for pending. Both disabled is unreachable with this infinite ticker.
The receiver result carries a pointer-sized payload. The two send paths
load pointer and length from +0x18 of its allocation, retain ownership
across pending, then use a locked decrement and the same last-owner slow
path `0x5a8e7c0`. These fields support Arc<Vec<u8>>.

The writer copies the option through +0x28/+0x30 and +0x58/+0x60.
The zero tag at `0x2b7b291` replaces 60.0 with 20.0 from `0x459b70`.
The nonzero tag keeps 60.0. This extends the earlier
[chunk deadline trace](../RE-012-greeting-deadline-115/README.md) to
the two message branches. The first driver used Option<Duration> with
an invalid nanosecond niche for None. The [chunk writer](../RE-012-node115-chunk-write/README.md)
now carries the separate tag and f64. [Updated callers](seconds-driver.json)
retain the same selector bodies and relocations. With the
[typed send](../RE-012-node115-greeting-write/README.md), the
[current pair](initialized-driver.json) stores the observed seconds for
both tags. Replay checks the corresponding whole driver hashes. The
explicit-timeout caller and both selector bodies are unchanged.

## Implementation and comparison

The loop uses Tokio select with default rotation and futures-util unfold.
Checks and sends complete serially. A pending tick survives a message win.
After a tick, the next delay begins on a fresh poll. The check callback
covers the [two-stage check](../RE-008-verify-peer-115/README.md). Result
0x45 suspends. Result 0x44 continues, marks the peer once and saturatingly
increments a u64. Other results produce the verification failure reason
and terminate the loop. The caller supplies the marker and check. The
API projects the count and reason at teardown. The meaning of the raw
kind byte beyond the skip condition, the complete connection lifecycle,
event representation, and exact error formatting remain open.

The original [isolated poll](../RE-012-node115-channels/records.json)
is preserved at 609 bytes for the same 613-byte FDE. Taking the address
of that future's poll exposes the full Context argument. At both native
sites `0x2ce0ea7` and `0x2ce0ec7`, the caller loads the waker first.
[The new driver](src/bin/stream.rs) retains both outer specializations
and leaves the receiver internal. Its callbacks are type witnesses only.
Six driver codegen units reproduce the call boundary. Other partition
counts produced different code, recorded in [validation](validation.txt).
This does not establish the original build settings.

| Target | Native bytes | Rebuilt bytes | Equal raw | Equal outside masks |
| --- | ---: | ---: | ---: | ---: |
| 0x2ced6b0 channel receive | 613 | 613 | 504 | 503/503 |
| 0x2ce0de0 core PollFn selector | 348 | 348 | 311 | 301/301 |
| 0x5cdf410 std context destructor | 71 | 71 | 59 | 55/55 |
| 0x5cdf270 std unwind guard | 37 | 37 | 26 | 21/21 |
| 0x5cf2ff0 Tokio RestoreOnPending, already registered | 86 | 86 | 72 | 71/71 |
| 0x2cf08b0 general unfold | 650 | 290 | unequal extent | unmeasured |
| 0x5cf32b0 key accessor | 83 | 63 | unequal extent | unmeasured |
| 0x5cf3b90 context defer | 162 | 156 | unequal extent | unmeasured |
| 0x2ccf230 pop in this build | 403 | 438 | unequal extent | unmeasured |
| 0x5cdfa40 result drop | 10 | 211 | unequal extent | unmeasured |

The two selector copies have equal code and relocation signatures. Only
one target interval counts. The queue pop has a separate matching build
in the channel packet. The active tick specialization uses the fixed
ten-second path. The general stream additionally stores optional first
delay, seed and mode fields. The seed's purpose is unresolved. No claim
is made for the outer FDEs, general ticker, helper closure, panic path
strings and line numbers across builds, linked ELF data or whole module
identity. No gate change is requested.

[Raw rebuilt bytes](rebuilt.hex) are concatenated in record order.
The only masks are four-byte PC32, PLT32, GOTPCREL and GOTTPOFF operands
plus the three-byte instruction prefixes of validated GOTTPOFF IE to LE
relaxations. Replay checks every destination including TLS offset -0x1130,
both resume tables and the 61-byte destructor panic message. It mutates
950 caller/data fields or bytes, all 951 unmasked code bytes in the five
equal-length comparisons, each of 48 displacement fields, four TLS
prefixes and eight dispatch entries. The next question is which timer
state and destructor calls account for the remaining unfold extent.

## Reproduce

Run from the checkout on Linux x86-64 with the locked packages already
cached, rustc 1.95.0 (59807616e, LLVM 22.1.2), GNU binutils 2.47 and
Python 3.14.10. The two Cargo target directories may retain dependencies.

```sh
set -eu
p=research/work-items/RE-012-node115-receive-select
export CARGO_BUILD_JOBS=3
export RUSTDOC="$(rustup which --toolchain 1.95.0 rustdoc)"
# The bind reconstruction changed the inlined timer. Use the current
# comparison below. The listen-bind packet also replays the original inputs.
for d in work/transport115/clean work/transport115/clean2; do
  CARGO_TARGET_DIR="$d" RUSTFLAGS=-Csave-temps cargo +1.95.0 rustc \
    --release --offline --locked --bin stream --manifest-path "$p/Cargo.toml" -- -Ccodegen-units=6
  python3 -B "$p/../RE-012-node115-listen-bind/dependents.py" receive-select "$d"
done
cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml --features peer-stream --lib tcp::peer::
for opts in '' '--all-features' '--release --all-features'; do
  cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml $opts
done
for n in lu_unfold_channel_115 lu_unfold_state_115 verify_peer_115 node115_channel_repoll_terminal transport_net_utils_closure_115; do
  python3 -B -m unittest discover -s tests -p "test_$n.py"
done
(cd "$p" && sha256sum --check MANIFEST.sha256)
```


See [the listener comparison](../RE-012-node115-listen-bind/README.md#earlier-comparisons)
for the original inputs, the changed poll and both offline replays.

## Evidence

- Change types: non-ui
- Test results: [Offline log](validation.txt) covers six peer tests, 28 default tests, 69 all-feature tests in each of debug and release, and 39 static tests. The repository-wide test run is separate and has unrelated failures.
- Proof of change: [Replay](records.json) binds both #115 callers to the metered channel and distinguishes the 60-second and 20-second chunk deadlines. Both release builds reproduced the records and raw bytes.
- Runtime logs: [Validation](validation.txt) uses in-memory duplex streams, paused clocks and the existing local tests. The captured node was never executed. No public networking or credentials were used.
