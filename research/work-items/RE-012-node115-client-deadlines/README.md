# RE-012 | What is live when a TCP client deadline is cancelled?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `transport`. Base `043140db1f03cf49f10d462436a5f385ad28abb3`
plus the [client](../RE-012-node115-tcp-client/README.md) and
[channel](../RE-012-node115-channels/README.md) changes in this checkout.
The [TCP client](../../../src/net-utils/src/tcp/client.rs) now uses
[two wrappers over a measured deadline](../../../src/net-utils/src/tcp/client/deadline.rs).
This change concerns the outer operation deadline. The frame writer's
chunk timeout remains independent.

## Observations

The earlier 198-byte cancellation build matched only 32 bytes and differed
at 138 unmasked positions. It timed the operation in one wrapper. In the
ELF three state bytes survive a pending connect at `0x5ab2ab8`. In addition
to the client future at +0x3d8, tables at `0x939f54` and `0x939f64` dispatch
on +0x3d0 and +0x3ca. Their panic arms identify base/src/lu.rs lines 24
and 33. Write and response read use line 16 and the common line 33.
All three timer constructors use line 35 column 15. [Replay](replay.py)
checks these Locations and replays the previous call, switch and branch checks.
[Raw records](records.json) retain the selected native fields, read arm,
full compared FDEs and relocation bindings.

| Event | Client connect | Client write | RPC read |
| --- | --- | --- | --- |
| Mode byte adjacent to state | 0 at 0x5ab2841 | 1 at 0x5ab3174 | 1 at 0x59f829b |
| Monotonic start | 0x5ab289b | 0x5ab31cf | 0x59f82fe |
| Convert seconds via 0x15ed960 | 0x5ab28b5 | 0x5ab31e9 | 0x59f831a |
| Deadline clock | 0x5ab28e8 | 0x5ab321c | 0x59f834e |
| Pending operation polls delay | 0x5ab2aae | 0x5ab35f0 | 0x59f8552 |
| Drop operation and delay | 0x5ab2afd | 0x5ab3670 | 0x59f85dc |
| Expiry formats error | 0x5ab2b51 | 0x5ab36c4 | 0x59f8637 |
| Else read monotonic clock | 0x5ab2b9b | 0x5ab36e6 | 0x59f8677 |
| Subtract start via 0x5c84210 | 0x5ab2bc4 | 0x5ab3721 | 0x59f86b2 |

The delay is polled only when the operation returns pending. A resolved
operation, including a stream error, reaches the subtraction. Expiry
uses the format template at `0x4326d0` and skips it. Both outcomes drop
the timed future before that branch. In the reconstruction the inner
result stays separate from elapsed-time errors until the wrapper returns.
The mode names and the private measurement type are inferences. No effect
of that byte on the error text, call result or duration has been proved.
This code makes no assumptions about exporting timing data.

The worker calls `0x5a5b2e0` at `0x5a7fc2d`. That destructor first tests
the outer byte for 3. A pending outer state owns a formatted label at +0x18.
With wrapper state zero, the nested socket belongs to the input at +0x80.
When the wrapper is suspended but the measured future has yet to start,
the corresponding input is at +0x2d8. Both paths consult the socket state
before calling `0x5a41f10`. With all three states pending the timeout at
+0x138 is dropped through `0x5a419f0`. The inner drop flag at +0x3c9
is cleared on both the normal and unwind paths. The label is released
afterwards. In the poll's unwind arms, `0x5ab2df6` and `0x5ab2e0a` store
state 2 before the corresponding calls to `0x5a47e40` and `0x5a485d0`.

At `0x5a419f0` the socket state is at +0x158. A live socket is released
before the scheduler handle at +0 and the optional timer at +0x10.
If socket release unwinds, `0x5a423a0` releases the sleep. At
`0x5a52494` tag 2 skips the timer cleanup. The other path calls
`0x5ceafd0` through slot `0x64dfe40`. A second scheduler handle and a
waker are released there. That optional timer body still differs.

## Rebuild and controls

The net-utils lockfile selects Tokio 1.53.1. Earlier standalone comparisons
retain their 1.52.3 locks. The manifest range accepts both. The cached
1.52.3 Sleep held the timer directly. The 1.53.1 candidate holds a driver
and an optional timer. On the trial with the new wrappers and 1.52.3 the
outer destructor had 93 bytes. In the 1.53.1 full-feature driver the
scheduler offsets 0x240, 0x160 and 0x90 agree with `0x5ab2946`.
The narrower feature trial produced 0x230, 0x150 and 0x88. Enabling
tokio_unstable produced 0x340, 0x218 and 0xa8. This supports a dependency
candidate and layout. The exact original package graph is unknown.

| Whole function | Native bytes | Rebuilt bytes | Equal raw | Equal outside masks |
| --- | ---: | ---: | ---: | ---: |
| 0x5a5b2e0 client cancellation | 198 | 198 | 181 | 178/178 |
| 0x5a485d0 connect wrapper | 115 | 115 | 100 | 99/99 |
| 0x5a47e40 measured deadline | 73 | 73 | 62 | 61/61 |
| 0x5a419f0 connection timeout | 136 | 136 | 111 | 100/100 |
| 0x5a423a0 sleep | 96 | 96 | 80 | 72/72 |
| 0x5a4f0e0 timer handle | 43 | 43 | 37 | 35/35 |
| 0x5cf1ce0 deadline handle | 43 | 43 | 37 | 35/35 |

All seven are core drop glue. Each complete STT_FUNC is paired with a
complete unwind FDE. They add 704 dependency bytes. Zero whole bodies
are raw-equal. The two identical handle bodies have distinct input objects,
callers and target extents. Only four-byte PLT32 and GOTPCREL fields are
masked for the new entries. Each target displacement is resolved and
mutated independently. Each unmasked instruction byte is also mutated.
The common path adds 38 selected call checks and 503 field and edge mutation
controls. The previously counted 2,038-byte socket connector and 174-byte
socket cancellation reproduce the same object bytes and masks, including
the earlier connector's four switch tables.

The [object excerpts](rebuilt.hex) and records also retain these unequal
extents. Only the two existing client mismatch entries are refreshed in
the registry. There is no shared alignment or successful byte credit.

| Native site | Native bytes | Rebuilt bytes |
| --- | ---: | ---: |
| 0x5ab2680 connect poll | 2,009 | 1,602 |
| 0x5ab2e60 write poll | 3,053 | 1,389 |
| 0x5a52490 optional timer | 136 | 210 |
| 0x5aa9050 error formatter | 58 | 66 |
| 0x5ce94c0 Tokio delay poll | 247 | 229 |
| 0x5a47f20 write wrapper cleanup | 202 | 97 |
| 0x5a44d30 write timeout cleanup | 174 | 124 |

In this driver the two client polls call outlined timeout construction
and poll helpers. In a one-codegen-unit trial more of the poll was inlined,
but the connector changed to 1,944 bytes. The enclosing polls, internal
write specialization, helper closure, original build settings, complete
component denominator and code and data identity remain open.

## Verification

The [chunk writer](../RE-012-node115-chunk-write/README.md#earlier-client-replays)
subsequently changed the client and shared its deadline module. Use the
linked archived-input commands to reproduce these historical comparisons
in the current tree.

Rust 1.95.0, LLVM 22.1.2, Linux x86-64, Python 3.14.10 and GNU objdump
2.47. [Driver](src/main.rs) retains the poll and drop roots. ThinLTO,
checked overflow, jemalloc and 24 net-utils codegen units are set by the
[manifest](Cargo.toml). See [offline logs](validation.txt) for two
separate builds and comparisons, implementation and static tests. Tests
include a zero deadline, an immediately ready error, timeout on both wrappers,
cancellation before and after timer registration, and loopback exchanges.
The node artifact was read statically. No captured program or external
service ran as part of these checks.

```bash
p=research/work-items/RE-012-node115-client-deadlines
for dir in work/transport115/clean work/transport115/clean2; do
  CARGO_TARGET_DIR="$dir" RUSTFLAGS=-Csave-temps cargo +1.95.0 rustc \
    --release --offline --locked --manifest-path "$p/Cargo.toml"
  python3 -B "$p/replay.py" "$dir"
done
cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml --all-features
(cd "$p" && sha256sum --check MANIFEST.sha256)
```

## Earlier client and channel comparisons

The original [client input](../RE-012-node115-tcp-client/client-before-deadlines.txt)
is retained as data with its original hash. Its two 1,118-byte polls and
unsuccessful 198-byte cancellation remain in the original records. Rebuilding
the earlier channel packet with the new client also changes its unmatched
worker from 4,775 to 5,807 bytes. Both queue-pop object bodies reproduce.
With the earlier source, two temporary paths generated 1,000 bytes for
the unmatched blocking receive stand-in in place of 106. All six other
comparison bodies remained the same. That seventh body uses a different
payload from the native call. No result depends on an equality claim for
it. The fixed path below reproduced both complete earlier records, including
the negative result. Run at the repository root with a fresh prior directory.
Build paths can affect partitioning, so other checkout locations may differ.

```bash
export CARGO_BUILD_JOBS=3
export CARGO_TARGET_DIR="$PWD/work/transport115/clean"
set -eu
mkdir -p work/transport115
tree=work/transport115/prior
mkdir "$tree"
mkdir -p "$tree/src/net-utils" "$tree/research/work-items"
for dep in "$PWD"/src/*; do
  if [ "${dep##*/}" != net-utils ]; then ln -s "$dep" "$tree/src/"; fi
done
cp -r src/net-utils/{src,Cargo.toml} "$tree/src/net-utils/"
cp research/work-items/RE-012-node115-tcp-client/client-before-deadlines.txt \
  "$tree/src/net-utils/src/tcp/client.rs"
cp research/work-items/RE-012-node115-ip-admission/ip-semaphore-before-utc.txt "$tree/src/net-utils/src/ip_semaphore.rs"
for p in research/work-items/RE-012-node115-{tcp-client,channels}; do
  cp -r "$p" "$tree/research/work-items/"
  RUSTFLAGS=-Csave-temps cargo +1.95.0 build --release --offline --locked --bins \
    --manifest-path "$tree/$p/Cargo.toml" --target-dir "$CARGO_TARGET_DIR"
  python3 -B "$p/check.py" "$CARGO_TARGET_DIR"
done
```

## Evidence

- Change types: non-ui
- Test results: [Offline checks](validation.txt) passed 12 client tests, 37 default tests, 84 all-feature tests in each of debug and release, 256 static checks and 17 catalogue and byte census tests. The repository-wide run has separate failures.
- Proof of change: [Two builds](records.json) preserve all seven cleanup functions outside their displacement masks. [Earlier client](../RE-012-node115-tcp-client/records.json) had 138 unmasked differences in the outer destructor. Both enclosing client polls still differ.
- Runtime logs: [Command output](validation.txt) includes local tests, static ELF reads, mismatch diagnostics and both earlier replays. No captured code was run.
