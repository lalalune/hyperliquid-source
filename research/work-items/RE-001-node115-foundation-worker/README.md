# RE-001 | Supervised Tokio workers and scheduling observations

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `043140db1f03cf49f10d462436a5f385ad28abb3` with integrated changes.
Static analysis and independent Rust builds. No captured execution.

## Call chains

The [completion survey](../RE-012-worker-completion-115/CONTRACT.md)
identified the two monitor futures. The [supervision packet](../RE-001-node115-foundation-supervision/README.md)
recovered their report channel and watcher. This packet follows both
launches through their Tokio allocation, vtable, harness and poll paths.
The [verifier](verify.py) checks these six paths including the indirect
selections and the calls into cleanup. The two sampler harnesses share
one poll implementation.

| Role | Spawn | Allocation | Vtable | Future poll |
| --- | --- | --- | --- | --- |
| Plain monitor | 15c94a0 | 16023f0 | 6402410 | 15ec6e0 |
| Traced monitor | 15ca2d0 | 16020e0 | 6402820 | 15eccb0 |
| Plain sampler | 15ca0b0 | 1601e80 | 6402460 | 15ed290 |
| Traced sampler | 15caed0 | 16011d0 | 6402b90 | 15ed290 |
| Plain worker | 15c8d30 | 1600ce0 | 6402c80 | 14fc520 |
| Traced worker | 15c9d40 | 1601430 | 6402d20 | 14fc040 |

At `0x15d6870` a nonzero flag selects the traced path. The callsite
at `0x64f03e0` describes a span named tokio_spawn_forever in base::lu
at base/src/lu.rs line 247. Its one field is discriminant. The borrowed
string value adapter matches at `0x15c0bc0`. The level and callsite checks
are consistent with tracing 0.1.41 info_span. The disabled span path
still wraps the task. The [implementation](../../../src/node115-base/src/worker.rs)
leaves subscriber setup to the caller.

## Monitors

Each poll routine creates 192 bytes of reference-counted state, clones
the name and metrics, starts the detached sampler and then instruments
and launches the worker. The handle stays live across the suspension
at state 3. Once the join completes the monitor releases the handle and
forces the cached argument summary before inspecting the result. Both
outcomes produce a String. The successful branch copies 42 bytes from
`0x46a39f`. The failure branch uses the Tokio JoinError display adapter
at `0x5ce1860`. The monitor releases its metrics reference before calling
the one-use reporter. The other owners have independent lifetimes.

The [earlier comparison](earlier.json) retained a five-byte extra jump
in both polls when the Arc allocation was written directly in the async
block. Constructing the shared metrics in a separate inline function
reproduces the landing pads. The four signed resume offsets in each
dispatch table are independently checked. Both spawn Locations in each
target monitor select line 368 column 9. The independent source calls
Tokio directly and its Locations differ. The cache cell, initializer
pointer, Once table, two literal templates and three overlapping reads
of the success message are bound separately.

## Measurement and sampling

The constructors at `0x14e5ac0` and `0x14e5bf0` both increment +0x10,
read the monotonic clock and allocate 72 bytes including the Arc header.
The wake table at `0x63fb018` selects four Futures task adapters. Wake
records the first representable timestamp in an empty slot and forwards
to the parent. The borrowed path at `0x15e94f0` matches with futures-core
0.3.31. Version 0.3.34 emitted a swap in place of the target's locked
bit clear. The owned path's helper still differs in a reload and padding.

The plain and traced worker polls take the timestamp, clear it and
count a schedule for each nonzero wake. Only a wake later than the last
poll end contributes idle time. Both slow-poll and long-delay comparisons
include equality at 50,000 ns. The timer reads around the actual inner
poll exclude the registration work. The elapsed durations saturate to
u64 nanoseconds and the atomic additions wrap. The memory order of
several operations is ambiguous on x86-64. The implementation uses
relaxed metric operations and the library AtomicWaker.

The snapshot at `0x5cfebc0` maps allocation offsets +0x28 and +0x78
to count and duration at snapshot offsets +0x20 and +0x80. The iterator
at `0x14e5330` retains the previous 224-byte snapshot, resets the
interval maximum and uses wrapping differences after the first sample.
The sampler at `0x15ed290` takes its first reading before waiting. Its
mean divides total nanoseconds by count with integer truncation and
multiplies the converted result by 1e-9. Zero count produces zero seconds.
The two comparisons at `0x15ed3d6` and `0x15ed3de` select names beginning
with tokio_scheduled_observer. For those names the full String is the
key and the per-name lock is released before the global observer runs.
Both observers use mode 1, threshold 0.1 and the default limit 1000.
Their secondary settings are 1.0 and 3.0 respectively. Both receive
zero-count samples. The global name is tokio_spawn_forever_scheduled.
The next wait is 60 seconds. The output sink, scaling and persistence
remain external, as do warning delivery and process exit.

## Evidence and limits

[Two offline comparisons](validation.txt) reproduce 2,987 first-party
bytes across the two complete monitor FDEs and 3,914 dependency bytes
across 25 FDEs. The two metric constructors are independent reconstructions
conservatively attributed to dependencies. No particular original metrics
crate version is established. Four existing windows were rechecked.
LLVM folds the equivalent plain boxed future and reporter destructors
in the monitor codegen unit. The second target cleanup is checked against
that body without new credit. [Records](records.json) retain target bytes,
raw scores, relocation fields and bindings. [Rebuilt bytes](rebuilt.hex)
use the recorded offsets. Only the four bytes of each ET_REL relocation
are masked. Both builds rejected changes to code, call targets, data
and table entries.

The handoff, sampler poll, two inner polls, cumulative snapshot and
owned wake helper still differ. Their raw comparisons are excluded.
The interval iterator is semantically reconstructed without byte credit.
The driver uses a small observer sink to retain code and is never executed.
The recorded 138 tests came from a crate build with optional Tokio
dependencies, which main does not have. They use only local code. No runtime
identity or full component completion is claimed. New code is MIT.
Published crates retain their own licenses.

## Migration

From [PR #11214](https://github.com/lalalune/hyperliquid-source/pull/11214).
A rebuild on 2026-12-17 used main's supervision and scheduled sources,
Tokio 1.53.1 with parking_lot 0.12.3 and only its rt, sync and time
features. It reproduced rebuilt.hex exactly, including both monitor bodies. The
records differed only in compiler-generated symbol names, so the strict
record comparison at the end of verify.py stopped. The bodies, bindings
and controls had already passed. The module
stays outside the crate build because its dependencies are not vendored
there. Its tests are in [checks.rs](checks.rs): 15 passed on this source.

## Replay

```sh
p=research/work-items/RE-001-node115-foundation-worker
for i in a b; do
    w=work/worker-$i
    CARGO_TARGET_DIR="$PWD/$w/tokio" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=64 \
        cargo +1.95.0 build --manifest-path "${p%-worker}-blocking/Cargo.toml" --offline --locked --release -j2
    CARGO_TARGET_DIR="$PWD/$w/alloc" cargo +1.95.0 build \
        --manifest-path "${p%-worker}-registration/Cargo.toml" --offline --locked --release -j2
    CARGO_TARGET_DIR="$PWD/$w/wake" cargo +1.95.0 build \
        --manifest-path "$p/Cargo.toml" --offline --locked --release -j2
    bash "$p/build.sh" "$w/out" "$w/alloc/release/deps" "$w/tokio/release/deps" "$w/wake/release/deps"
    python3 -B "$p/verify.py" "$w/out"
    r="$w/wake/release/deps" t="$w/tokio/release/deps"
    rustc +1.95.0 --crate-name checks --edition=2024 -C overflow-checks=yes --test -o "$w/checks" \
        -L "dependency=$t" -L "dependency=$r" --extern "tokio=$(echo "$t"/libtokio-*.rlib)" \
        --extern "parking_lot=$(echo "$t"/libparking_lot-*.rlib)" --extern "tracing=$(echo "$r"/libtracing-*.rlib)" \
        --extern "futures_util=$(echo "$r"/libfutures_util-*.rlib)" --extern "rustc_hash=$(echo "$r"/librustc_hash-*.rlib)" "$p/checks.rs"
    "$w/checks"
done
```

## Handoff follow-up

The [typed callback update](../RE-001-node115-foundation-handoff/README.md)
retains the previous [1,498-byte attempt](prior-handoff.json). The std-only
tracing build here now emits 1,743 bytes for this function. Both comparisons
remain excluded in this packet. The two monitor bodies and all 29 other
replayed bodies are unchanged.
