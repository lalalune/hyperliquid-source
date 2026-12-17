# RE-012 | How do the TCP registries find and share a peer's counters?

Component `transport`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `043140db1f03cf49f10d462436a5f385ad28abb3` with the working
tree identified in [validation.txt](validation.txt). Only static reads of
the captured ELF were performed.

This change covers the two getters and their shared key in
[asynchronous.rs](../../../src/net-utils/src/tcp/asynchronous.rs),
the [snapshot projection](../../../src/net-utils/src/tcp/asynchronous/reporting.rs),
[lazy task guards](../../../src/net-utils/src/tcp/asynchronous/logs.rs)
and [stream tests](../../../src/net-utils/tests/tcp_polls.rs).
It updates the comparison registry, its count assertions and the two
existing replays referenced below. No complete transport gate changes.

## Observations

The constructor at 0x4784d00 calls the traffic getter twice at 0x4784d1c
and 0x4784d30, then the LZ4 getter at 0x4784d41 and 0x4784d55. Each
pair covers both directions. [The stream replay](../RE-012-node115-tcp-stream-polls/README.md)
also binds the caller and the requested versus destination port.

| Operation | Traffic | LZ4 |
|---|---|---|
| Getter | 0x4781450 | 0x4785a10 |
| Task initializer slot | 0x64fdc60 | 0x64fdcb0 |
| Mutex and map slot | 0x64fdc20 | 0x64fdcc0 |
| Pack direction, port and IP | 0x4781491 | 0x4785a54 |
| Entry call | 0x47814b4 | 0x4785a77 |
| Probe | 0x476f130 | 0x476f010 |
| Bucket stride | 32 | 40 |
| Growth call via GOT | 0x64eb148 | 0x64eb130 |
| Growth body | 0x47654a0 | 0x4763c20 |

The task's once state at +8 precedes the mutex/map once state at +56.
Then the getter acquires the byte mutex and passes the map at +8.
The key's address, port and direction occupy offsets 0, 4 and 6.
The comparison loops at 0x476f1c4 and 0x476f099 check the port, direction
and address, in that order. Tag 2 at +0x16 of the entry result takes
the occupied path. The vacant path allocates counters and inserts the
entry. Both paths clone the handles before unlocking. At 0x4785bf8
the direction and port loads precede the three Arc increments. These
metadata fields sit at +26 and +24 in the compression value.

The probes at 0x476f157 and 0x476f02f and four growth sites call the
same routine at 0x47675c0. It initializes the hash state from two key
words and two 16-byte constants. Three calls into 0x4767140 establish
a different field order from either storage or comparison.

| Call | Input | Byte count |
|---|---|---:|
| 0x4767628 | direction at +6, zero extended | 8 |
| 0x4767640 | IPv4 octets at +0 | 4 |
| 0x476765b | little-endian port at +4 | 2 |

Direction zero is incoming and one is outgoing. The private map key
now implements these hash and equality operations. The public tuple
remains `(Ipv4Addr, u16, Direction)`. This affects bucket choice and
can change unsorted iteration order. No process-specific hash seed
or stable ordering of equal-rate rows is inferred.

## Implementation choices and negative controls

[The report tasks](../RE-012-node115-tcp-reports/README.md) still need
a caller-supplied home and runtime. With `tcp-reports`, configure them
before opening streams. The first getter fixes the configuration for
both lazy task initializers. If no configuration is available it chooses
manual snapshots, opens no files and rejects late configuration. That
fallback is a local integration choice. The captured task supervisor
and the startup path remain open. The traffic and compression task
poll bodies still differ in size.

[control-builds.json](control-builds.json) retains the earlier objects
and their own relocation fields. The original hash and the target both
span 406 bytes. The original wrote 4, 2 and 8 bytes and matched just
351/386 outside its fields. Copying the fields into a tuple before hashing
produced 407 bytes. Hashing by reference restored the three writes.
A separate lookup wrapper (`lookup` and `split`) specialized the map
pointer or introduced another call. The implementation uses the standard
map entry method directly. With a separate configuration test on every
access (`noinline`), the 1,058-byte traffic function matched just 238/902
outside its own fields. Moving configuration into the lazy initializers
(`lazy`) restored all 906. Cloning the LZ4 metadata first (`order`) left
one three-byte return-register copy in the library build.

## Scope of the two comparisons

The ordinary reporting build binds the actual crate and both table
specializations. The second, compile-only root includes the unchanged
asynchronous module by path, with the TCP constructor in its crate.
It uses the real net-utils types and codec functions. Its async-tcp
dependency also supplies shared Arc cleanup. The two LLVM inlining
thresholds apply only to this root. They preserve the separate map
entry call in this comparison. Default inlining (`direct`) folded
the lookup into each getter. The local build without that dependency's
async-tcp instantiations (`inline205`) used direct Arc cleanup calls.

In the library context both getters copy the destination address to
RAX before returning. In the local context neither does. The target
does this for traffic only. The chosen comparisons use **whole functions
from different builds**. No instruction was removed or stitched into
another body. The replay keeps both alternate getter extents (1,024 and
1,055 bytes) and local entry extents (291 and 273) as failures. It also
rechecks the constructor and shared 471-byte writer without adding them
to coverage. The full node's original crate layout and build flags are
unknown.

[records.json](records.json) and [rebuilt.hex](rebuilt.hex) retain
target bytes, .eh_frame boundaries, complete Rust STT_FUNC bytes, signed
addends, raw offsets and all bindings. Only four-byte PC32, PLT32 and
GOTPCREL fields are masked. The replay checks the actual call targets,
import names, allocation sizes, constants, source locations, initial
guard storage and both entries in each of four once vtables. The
growth callbacks are distinguished through their parent operands and
24/40-byte Arc deallocations. A bound destination does not establish
equality of its body. The task initializers, allocator, operating system
and remaining runtime calls still require independent comparisons.

| New scope | FDEs | Bytes | Raw equal bytes | Equal outside fields |
|---|---:|---:|---:|---:|
| Traffic getter | 1 | 1,058 | 906 | 906/906 |
| Compression getter | 1 | 1,021 | 873 | 873/873 |
| Entry, hash, growth, cleanup and once methods | 17 | 5,490 | 5,163 | 5,154/5,154 |
| Total | 19 | 7,569 | 6,942 | 6,933/6,933 |

Only the 182-byte in-place growth guard drop is raw equal. The two
getter rows replace earlier size mismatches in the catalogue. The
original no-report results and three changed negative bodies remain
in the stream packet. The 60 first-party transport comparisons total
16,854 relocation-qualified bytes. Twelve registered first-party size
mismatches remain and the total component extent is unknown.

## Reproduce

From the repository root with the packages cached, use two empty
target directories. The comparison binaries are never run.

```sh
K=research/work-items/RE-012-node115-registry-keys
R=research/work-items/RE-012-node115-tcp-reports
P=research/work-items/RE-012-node115-tcp-stream-polls
for d in work/transport115/key-a work/transport115/key-b; do
  export CARGO_TARGET_DIR="$d" RUSTFLAGS=-Csave-temps
  cargo +1.95.0 build --manifest-path "$R/Cargo.toml" --release --offline --locked
  cargo +1.95.0 build --manifest-path "$P/Cargo.toml" --release --bins --offline --locked
  cargo +1.95.0 rustc --manifest-path "$K/Cargo.toml" --release --offline --locked -- -Cllvm-args=-inline-threshold=205 -Cllvm-args=-inlinehint-threshold=205
  python3 -B "$K/replay.py" "$d"
  python3 -B "$P/verify.py" "$d"
  python3 -B "$R/replay.py" "$d"
done
unset RUSTFLAGS CARGO_TARGET_DIR
cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml --all-features
cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml --release --all-features
cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml --release --features tcp-reports --test tcp_reports -- --nocapture
(cd "$K" && sha256sum -c MANIFEST.sha256)
```

## Evidence

- Change types: non-ui
- Test results: [Offline output](validation.txt) covers 43 default tests and 97 all-feature tests in each of debug and release, the isolated report test and two builds of all three replays. The earlier repository-wide run had 79 failing test files. See the [failure list](../RE-012-node115-admission-diagnostics/validation.txt).
- Proof of change: The initial hash failed at 35 non-relocation offsets. The new comparisons reject mutations at all 6,933 unmasked positions and redirects at all 159 masked operands. Both getters and both growth routines are bound to one key hash.
- Runtime logs: [Test excerpts](validation.txt) include the six direction/port combinations, 384 distinct keys through growth, first use without configuration and a paused-clock file run with a synthetic endpoint. No captured node or public network was used.
