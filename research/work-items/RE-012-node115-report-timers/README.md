# RE-012 | What owns the TCP reporters during the first delay?

The poll offsets in this packet refer to the [earlier writer](../RE-012-node115-report-timestamps/logs-before.txt).
For the current writer and a replay of these inputs in an isolated copy,
see the [timestamp comparison](../RE-012-node115-report-timestamps/README.md#reproduction).

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`,
base `043140db1f03cf49f10d462436a5f385ad28abb3`. Transport scope covers
the two reporting tasks and their timer and writer lifetimes. This
continues the [report writers](../RE-012-node115-tcp-reports/README.md)
and the [nested timer](../RE-012-node115-listen-bind/README.md).
The captured image was read statically.

## Observation

The allocators at `0x47809d2` and `0x47833ee` receive 0x150. Each
initializer copies 0x150 bytes from the stack and passes the allocation
and vtable in RCX and R8 to `0x15d6730`. Both vtables have size 336 and
alignment 8. Slots zero and three give the destructor and poll.

| Evidence | Traffic | LZ4 |
| --- | --- | --- |
| Spawn call | 0x4780a1b | 0x4783434 |
| Vtable | 0x6497428 | 0x6497698 |
| Poll | 0x4781880 | 0x4784e90 |
| Outer and inner dispatch tables | 0x7e1b00, 0x7e1b10 | 0x7e1c08, 0x7e1c18 |
| First store on suspension | 0x4781d47 | 0x4785418 |
| Task drop | 0x4780b20 | 0x4783670 |
| Outer delay drop | 0x4780f80 | 0x4783e20 |
| Inner delay drop | 0x4781000 | 0x4783ea0 |
| Tokio Sleep drop | 0x4780ca0 | 0x4783910 |
| Optional timer release | 0x4780ef0 | 0x4783cf0 |
| Writer release | 0x4780d00 | 0x4783970 |

Entry with tag zero at +0x148 jumps to initialize the delay at +0xb0.
The observed constants are three copies of 30.0 or 300.0. The two
dispatches read +0x140 and +0x138. A pending poll stores 3 at +0x138,
+0x140 and +0x148 in that order. The writer occupies the first 176 bytes.
In each destructor a task tag of zero takes the writer drop directly.
A suspended task checks the outer and inner delay tags. If both are
suspended, the scheduler handle at +0xd0 and optional timer at +0xd8
are released before the writer. The writer also has an unwind edge.

## Reconstruction and controls

The [tasks](../../../src/net-utils/src/tcp/asynchronous/logs.rs) capture
each writer once in a pinned boxed async block and use the same seconds
helper as the listener. The available caller still supplies a home and a
Tokio handle. This evidence does not resolve the named task supervisor,
the process startup path or its shutdown policy.

The old futures were each 472 bytes in the test build. Neither was
passed through a two-word trait object. The new test checks the two-word
handle and the 336-byte, eight-aligned object. It polls with paused time
and drops the task before polling or during the first delay. Reopening
the same path uses a fallback callback that panics on a leaked registration.
The existing integration test also checks both deadlines and file contents.

[Replay](proof.py) checks the earlier 48 calls and constants, 10 additional
cleanup calls, four signed dispatch tables and their 16 corruption controls.
It finds both object vtables through RELA and resolves their actual methods.
The rebuilt vtables share one drop function. Each comparison uses a complete
target FDE and complete compiler STT_FUNC. [Records](records.json) give
target bytes, source offsets in decoded [hex](rebuilt.hex), raw differences
and the PC-relative relocation list. Only four bytes per PLT32 or GOTPCREL
field are masked. All 54 operands are bound independently. Redirecting each
field and changing each of 800 unmasked bytes must fail the respective check.

| Function | Target bytes per copy | Rebuilt | Raw equal, traffic / LZ4 | Equal unmasked per copy |
| --- | ---: | ---: | ---: | ---: |
| Task drop | 172 | 172 | 144 / 144 | 136/136 |
| Delay drop | 126 | 126 | 103 / 102 | 102/102 |
| Wait drop | 114 | 114 | 90 / 90 | 90/90 |
| Sleep drop | 96 | 96 | 76 / 76 | 72/72 |
| Task poll | 1673 / 1828 | 486 / 553 | — | — |
| Timer release | 136 | 210 | — | — |
| Writer release | 360 | 450 | — | — |

All 1,016 newly qualified bytes are core drop glue. The polls call
a shared 953-byte timer helper where the node inlines both timer layers.
The table, timer and writer matches leave callee identity open where
the full bodies differ. No first-party or milestone gain is claimed.

The [prior input](logs-before.txt) remains available for the two original
negative polls. With Tokio 1.52.3 the new tasks produce 442 and 509 bytes.
[Writer replay](writers.py) preserves those [alternate bodies](writers.json),
checks the three new outgoing call offsets and requires byte identity of
every previously compared serializer. The getter and elapsed-sample probes
now import the listener modules and constants used by the real tasks.

## Reproduction

Linux x86-64, Rust 1.95.0, LLVM 22.1.2, Python 3.14.10, GNU objdump 2.47
with Intel syntax and no raw instruction bytes over exact FDE ranges.
The comparison uses the same report driver, Tokio 1.53.1 full features,
ThinLTO with overflow checks and 48 net-utils units. Use the pinned ELF
and cached crates from the repository root.

```bash
set -eu
prefix=research/work-items/RE-012-node115
p=$prefix-report-timers
s=$prefix-lz4-timing
cargo +1.95.0 run --offline --locked --manifest-path "$s/Cargo.toml" --example elapsed > work/report-elapsed.txt
for run in a b; do
  (
    export RUSTFLAGS=-Csave-temps CARGO_TARGET_DIR="work/report-task-$run"
    cargo +1.95.0 build --offline --locked --release --manifest-path "$p/Cargo.toml"
    python3 -B "$p/proof.py" "$CARGO_TARGET_DIR"
    export CARGO_TARGET_DIR="work/report-writer-$run"
    cargo +1.95.0 build --offline --locked --release --manifest-path "$prefix-tcp-reports/Cargo.toml"
    python3 -B "$prefix-tcp-reports/replay.py" "$CARGO_TARGET_DIR"
    cargo +1.95.0 rustc --release --offline --locked --manifest-path "$prefix-registry-keys/Cargo.toml" \
      -- -Cllvm-args=-inline-threshold=205 -Cllvm-args=-inlinehint-threshold=205
    python3 -B "$prefix-registry-keys/replay.py" "$CARGO_TARGET_DIR"
    cargo +1.95.0 rustc --release --offline --locked --manifest-path "$s/Cargo.toml"
    python3 -B "$s/proof.py" "$CARGO_TARGET_DIR" --fixture work/report-elapsed.txt
  )
done
for opts in '--features tcp-reports' '--all-features' '--release --all-features'; do
  cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml $opts
done
for name in first_party_byte_census_115 node115_catalogue '*transport*115'; do
  python3 -B -m unittest discover -s tests -p "test_$name.py"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

- Change types: non-ui
- Test results: [Offline logs](validation.txt) include 100 reporting tests and 138 all-feature tests in each of debug and release. The earlier [repository-wide test](../RE-012-node115-admission-diagnostics/validation.txt) had failures in 79 of 1,793 files and predates this change.
- Proof of change: The prior layout fails the handle-size assertion. The boxed tasks satisfy the handle and payload checks, release their registrations and reproduce eight complete cancellation bodies in two builds. Earlier writer, registry and sampled timing checks also passed twice.
- Runtime logs: [Validation](validation.txt) uses disposable local output, loopback tests and idle synthetic timers. No captured process, public network, node home, signing key, chain action, container or hosted CI run.
