# RE-012 | What starts the TCP reporters and which lines do they write?

The poll offsets in this packet refer to the [earlier writer](../RE-012-node115-report-timestamps/logs-before.txt).
For the current writer and a replay of these inputs in an isolated copy,
see the [timestamp comparison](../RE-012-node115-report-timestamps/README.md#reproduction).

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The change connects the TCP registry getters and snapshot operations in
`src/net-utils/src/tcp/asynchronous` to two Rust reporting tasks. It includes
the feature dependencies, Cargo lock, isolated test, static comparison and
catalogue entries. The node and the comparison binary were never run.

The earlier poll bodies below use the [original timer input](../RE-012-node115-report-timers/logs-before.txt).
The [boxed task comparison](../RE-012-node115-report-timers/README.md)
preserves the current polls and both sets of writer edges. The same
replay checks every serializer under both task layouts.

## First use and scheduling

The [previous transport comparison](../RE-012-node115-tcp-stream-polls/README.md)
established the counter updates and snapshot transforms. This packet
follows those snapshots into the actual file writers. [replay.py](replay.py)
checks both pairs of guards, task names, relocated vtables, timer constants,
48 call edges and selected data paths from the captured ELF.

| Property | Traffic | LZ4 |
|---|---|---|
| Getter | 0x4781450 | 0x4785a10 |
| Task guard before map guard | 0x64fdc68 then 0x64fdc58 | 0x64fdcb8 then 0x64fdcf8 |
| Initializer | 0x4780990 | 0x47833c0 |
| Directory name | tcp_traffic | tcp_lz4_stats |
| Daily writer at 0x1546700 | 0x47809ae | 0x47833db |
| Convert to hourly at 0x1546000 | 0x47809bf | No such call |
| Spawn at 0x15d6730 | 0x4780a1b | 0x4783434 |
| Task | traffic_logger | lz4_stats |
| Vtable and poll | 0x6497428 → 0x4781880 | 0x6497698 → 0x4784e90 |
| Delay | 30 seconds | 300 seconds |
| Acquire, collect, release | 0x4781c51, 0x4781cae, 0x4781cb7 | 0x478527e, 0x47852f9, 0x4785302 |

Each task object has size 0x150 and alignment 8. The first iteration
delays before sampling. The traffic loop reloads its constants at
`0x4781d17` after writing. The LZ4 loop reloads at `0x47853e8` after
writing or skipping the interval. A late poll starts a fresh delay.
The map locks cover the snapshots. Sorting, JSON encoding and disk
writes occur after release. The
[traffic continuation](../RE-012-node115-traffic-cycle/README.md) and
[writer owners](../RE-008-line-writer-owners-115/README.md) give the
earlier independent scheduling and rotation evidence.

## Payloads and framing

All three consumers read UTC separately via `0x1629690`, select the
date or hour via `0x1546570`, and supply the time and payload to a line
framer. The timestamp caller `0x4779470` emits quotes around the adapter
at `0x4783120`. Its date and time formatters are separated by the character
0x54. The resulting UTF-8 JSON is a two-element array followed by LF.
The endpoint is an array containing the direction string (`In` or `Out`),
dotted IPv4 string and numeric port, in that order.

| Consumer → framer | Payload | Emission |
|---|---|---|
| 0x476f920 → 0x47742b0 | Array of endpoint and rate pairs | Every traffic snapshot including an empty array |
| 0x476f4a0 → 0x4774080 | Array of rows with endpoint, raw bytes, block count and encoded/raw | Only a nonempty row vector |
| 0x476f710 → 0x4774800 | One array with total raw bytes, total block count and total encoded/raw | Only positive total raw bytes |

At `0x4781cdf` a length below two skips the sort and falls through to
the write. At `0x4785310` zero length skips only the peer write.
The aggregate guard at `0x478534b` uses total raw bytes. The ratio at
`0x4785397` divides the accumulated byte counts. Two integer writes
at `0x47748e3` and `0x47748f1` precede the float at `0x4774993`. The
per-peer fields at +8, +16 and +24 from `0x47823d3..0x47823e1` are
consumed in order at `0x4776e52`, `0x4776eb7` and `0x4776f23`.

The [earlier JSON model](../transport-peer-json-115/README.md) used a
different float conversion in one example. The first probe with
serde_json 1.0.140 also printed `1e22`. Its
[escaping helper](earlier.json) was 939 bytes against 552.
The captured peer and summary writers call `0x5d0e4c0`, corroborated by
the [zmij census](../RE-002-node115-thinlto-wave3-census/census.json).
The [escaping census](../RE-002-node115-concrete-crates-wave17-census/census.json)
identifies serde_json 1.0.154. With that version and zmij 1.0.23, both
complete helpers reproduce outside relocation fields and the example
prints `1e+22`. The failed earlier expectation is in the test log.
Non-finite values serialize as JSON null.

## Reconstruction choices

The `tcp-reports` feature exposes `tcp::asynchronous::enable_reports`.
The caller supplies a home directory and a Tokio handle once, before
opening the first stream. The [getter comparison](../RE-012-node115-registry-keys/README.md)
binds each task to a lazy function pointer. In that reconstruction the
first getter fixes the mode for both tasks. Late setup returns false.
Configuration
alone starts no work. Each first registry access after configuration
opens the corresponding writer and detaches one task before locking the
map. Without configuration the existing manual snapshot functions remain
available with no filesystem work. Manual snapshots consume the same
counters as the reporters.

This configuration boundary is local to the reconstruction. Production
startup, environment discovery and the full named task supervisor at
`0x15d6730` remain unconnected. The new tasks use ordinary Tokio sleeps
and the shared `DailyLiner`. They write under
`data/tcp_traffic/hourly/YYYYMMDD/H` and `data/tcp_lz4_stats/YYYYMMDD`
relative to the supplied home. Timer layout, supervisor policy, cancellation
on runtime shutdown, exact write failure handling and process lifetime
have no full equivalence claim. The comparison covers ordinary timing,
ordering and payloads. No captured binary, existing user directory or
network endpoint was used for the reporting tests.

## Reproduce

From the repository root use Linux x86-64, Rust 1.95.0 (59807616e,
LLVM 22.1.2), Python 3.14.10 and the cached locked packages. The probe
keeps the real stream constructor and configuration entry point visible,
using ThinLTO, unwind, overflow checks, jemalloc and 48 net-utils codegen
units. With the [timing observer](../RE-012-node115-lz4-timing/README.md)
the initial 32-unit build inlined the IPv4 serializer. The 48-unit
build reproduces the original records and compiler bytes in full. Inspection used GNU objdump 2.47 with `-d -Mintel --no-show-raw-insn`
and exact FDE bounds. No timeout or partial instruction window was used
for a function comparison.

```bash
p=research/work-items/RE-012-node115-tcp-reports
for d in work/transport115/a work/transport115/admit-b; do
  CARGO_TARGET_DIR="$d" RUSTFLAGS=-Csave-temps cargo +1.95.0 build \
    --manifest-path "$p/Cargo.toml" --offline --locked --release
  python3 -B "$p/replay.py" "$d"
done
cargo +1.95.0 test --manifest-path src/net-utils/Cargo.toml --offline --locked \
  --features tcp-reports --test tcp_reports -- --nocapture
cargo +1.95.0 test --manifest-path src/net-utils/Cargo.toml --offline --locked \
  --features tcp-reports --lib tcp::asynchronous::logs
```

The [raw rebuild](rebuilt.hex) contains complete STT_FUNC bodies in
[record order](records.json). The replayer starts at the two actual
async closures and follows object relocations through the three payload
writers to the time, endpoint and float functions. Only recorded
four-byte PC32, PLT32 and GOTPCREL fields are excluded. Raw differences
and unaligned bodies are retained.

| Function | VA | Target | Rebuild | Raw equal | Equal outside fields |
|---|---|---:|---:|---:|---:|
| IPv4 serializer | 0x4772bc0 | 641 | 641 | 601 | 597/597 |
| Time Display adapter | 0x4783120 | 81 | 81 | 73 | 73/73 |
| Traffic poll | 0x4781880 | 1,673 | 587 | — | — |
| LZ4 poll | 0x4784e90 | 1,828 | 652 | — | — |
| Escaping | 0x4778320 | 552 | 552 | 520 | 512/512 |
| Date | 0x1628bc0 | 527 | 527 | 503 | 503/503 |
| Time | 0x162a760 | 566 | 566 | 538 | 538/538 |
| Float | 0x5d0e4c0 | 945 | 945 | 868 | 841/841 |
| Endpoint serializer | 0x4781f10 | 811 | 881 | — | — |

Only the first two matched functions add dependency coverage, 722 bytes.
The other four matches were already registered. The two polls and
endpoint serializer remain size mismatches. This leaves transport at
58 first-party functions and 14,775 relocation-qualified bytes. The
full component identity gate remains open.

## Evidence

- Change types: non-ui
- Test results: [Offline excerpts](validation.txt) include the exponent regression, five earlier transport replays, 43 default tests and 94 all-feature tests each in debug and release. The full repository run in the [admission evidence](../RE-012-node115-admission-diagnostics/validation.txt) spanned concurrent edits and failed in 79 of 1,793 test files. It preceded this reporting change.
- Proof of change: Two target directories reproduce six complete helper comparisons and three size mismatches. The controls reject 3,064 changed instruction bytes and 13 redirected operands. No full raw-equal function is claimed.
- Runtime logs: [Paused-time tests](validation.txt) used an in-memory frame writer, two streams sharing a synthetic endpoint and a temporary directory. They verify the initial delays, late wakeups, counter reset, empty second compression interval, separate aggregate, newline framing and both path layouts. Dropping the test runtime flushed both writers.
