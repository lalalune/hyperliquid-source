# RE-012 | TCP report framing, rotation and stream release

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`,
base `043140db1f03cf49f10d462436a5f385ad28abb3`. This extends the
[timestamp and ownership analysis](../RE-012-node115-report-timestamps/README.md).
The question is when a TCP report replaces the old stream, releases the
partial JSON and publishes its time. Static reads only of the captured ELF.

## Observations

* Poll transfers at `0x4781d12`, `0x4785346` and `0x47853bd` lead to the
  traffic, LZ4 peer and LZ4 total writers. Each gives a distinct copy of
  the timestamp to `0x1546570`. A missing stream skips publication. On a
  bucket change the new stream is prepared at `0x14c3b30` before destroying
  the old stream at `0x4770570`. The total writer's replacement call at
  `0x476f7fe` has a landing at `0x476f8e1` which installs 80 bytes before
  unwind resumes. It skips both the date/hour stores and the time update.
* Calls at `0x476fa96`, `0x476f616` and `0x476f875` pass the selected stream,
  a timestamp snapshot and the borrowed tuple to `0x47742b0`, `0x4774080`
  and `0x4774800`. The traffic framer starts with 128 bytes. At `0x4774348`
  it releases the partial buffer before inspecting the JSON error at
  `0x477435e`. Success copies the time, appends one LF and calls
  `0x14c37f0` at `0x477441b`. The stream owner publishes the timestamp
  on normal return from framing, including an encoding error.
* The per-stream byte at +170, shared flag through `0x64e0f88` and
  stream presence are checked in sequence. The shared byte at
  `0x64ffe50` lies in zero-initialized storage. The total writer and
  replacement destructor reach the same file opener, buffer flush and
  by-reference I/O error destructor. Releasing a stream can open an
  untouched file. The cleanup at `0x477061a` drops the optional buffer at
  `0x4770030` if a flush unwinds. Its cleanup closes the descriptor even
  if the buffer's own destructor unwinds.

[DailyLiner](../../../src/node115-base/src/daily_liner.rs) preserves its
public borrowed rotation API and uses a value-taking bucket selector
internally. A pending line pairs the selected stream and timestamp.
Mapping the successful encoding to the owned buffer drops the buffer first
on error. The earlier `is_ok()` discarded the error first.
[Liner](../../../src/node115-base/src/liner.rs) now leaves the flush
implementation in its defining module for optimization. The independent
[tests](../../../src/node115-base/tests/daily_liner.rs) force an old-file
open failure and an encoder panic on opposite sides of the date update.
The stream and timestamp remain usable in both cases.

## Comparison

| Complete FDE | Size | Raw equal | Equal outside relocation fields | Exception table |
| --- | ---: | ---: | ---: | ---: |
| LZ4 total writer `0x476f710` | 521 | 481 | 477/477 | 24/24 |
| RecordWriter drop glue `0x4770570` | 213 | 163 | 161/161 | 32/32 |
| Optional buffered file drop glue `0x4770030` | 103 | 81 | 79/79 | 12/12 |

Only the first row earns new first-party credit. [Raw output](rebuilt.hex)
is indexed after hex decoding. [Records](records.json) include target
bytes, complete object functions, masks, bindings and unwind rows.
[Replay](proof.py) zeros only the four-byte PC-relative operands identified
by the object relocations. The three new comparisons use PLT32 and
GOTPCREL with addend −4. All 30 operands must also resolve to the expected
destinations. The replay rejects 717 separate unmasked-byte changes and
30 redirected references. No exception-table bytes are masked. The
387-byte rotation helper, 354-byte lazy opener, 209-byte I/O error drop
and 442-byte buffered destructor qualify again without new credit.

[Compilation](build.py) reads the actual private newtype, serializer and
writer from [asynchronous.rs](../../../src/net-utils/src/tcp/asynchronous.rs)
and [logs.rs](../../../src/net-utils/src/tcp/asynchronous/logs.rs).
[Writer roots](line.rs) retain the timestamp return ABI even though the
poll callers ignore the result. [Stream roots](stream.rs) compile the
production stream sources with a module-private opener and retain the same
four I/O entries used in the [Foundation replay](../RE-001-node115-foundation-liner/README.md).
Comparison binaries are never run. This is an isolated compiler context.
The ordinary locked reporting build still emits 617, 617 and 517 bytes.
Both builds emit identical bucket and frame bodies for the three paths.

The two isolated vector writers are 625 bytes each against 621. They test
the local flag against one and branch on inequality. The target compares
against zero and branches on equality. The moved-vector cleanup has extra
branches and a different exception table. No credit for either writer.
The three JSON framers are 547, 547 and 1029 bytes against 555, 555 and
1103. The record opener differs at equal length. The clock, buffer flush,
polls, remaining callees and whole-image binding are still open.

## Reproduction

These records retain the earlier caller and constructor. For this
historical comparison use an isolated copy of the tree, restoring
[the earlier DailyLiner](../RE-012-node115-report-vectors/daily-before.txt)
and [the earlier RecordWriter](record-before.txt) as
`src/node115-base/src/daily_liner.rs` and `src/node115-base/src/record_writer.rs`
in the copy. The [vector comparison](../RE-012-node115-report-vectors/README.md)
checks all three writers against the later sources.

Use Linux x86-64, rustc 1.95.0, cached dependencies and Bash. GNU objdump
2.47 in Intel syntax was used over the indicated FDEs. Run from the root.

```bash
set -eu
p=research/work-items/RE-012-node115-report-lines
ep=research/work-items/RE-012-node115-report-endpoints
for pass in a b; do
    dir=$(mktemp -d "work/lines-$pass.XXXXXX")
    CARGO_TARGET_DIR="$PWD/$dir" RUSTFLAGS=-Csave-temps cargo +1.95.0 build \
        --manifest-path "$ep/Cargo.toml" --offline --release --locked \
        --message-format=json > "$dir/messages.json"
    python3 -B "$p/build.py" "$dir" "$dir/messages.json" "$dir/probe"
    python3 -B "$p/proof.py" "$dir/probe" "$dir"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
base=src/node115-base/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path "$base" --lib --test daily_liner --test liner_rotation --test record_writer
cargo +1.95.0 test --offline --locked --manifest-path "$base" --release --test daily_liner --test liner_rotation --test record_writer
for flags in '' '--features tcp-reports' '--all-features' '--all-features --release'; do
    cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml $flags
done
```

The older Foundation caller replay resolves the borrowed `rotation` symbol
directly. The earlier reporting comparison expects a separate `write_with`
call at +72. To replay either original experiment use an isolated copy
of the tree with [daily-before.txt](daily-before.txt) and
[liner-before.txt](liner-before.txt) as `src/node115-base/src/daily_liner.rs`
and `src/node115-base/src/liner.rs`. The earlier evidence is preserved.

## Channel regression observed during validation

The current transport integration suite also exercised `recv_timeout`
with `Duration::MAX`. Adding the duration to the clock panicked even
for an immediately available item or closed queue.
[The bounded helper](../../../src/net-utils/src/primitives.rs) uses checked
addition and waits for notification if no representable deadline exists.
[Tests](../../../src/net-utils/tests/channel_deadline.rs) cover finite and
zero deadlines, queue draining, send and closure. This is an assumption
of the local bounded helper. The reconstructed metered unbounded channel
is separate. No #115 byte or behavior credit for this timeout assumption.

## Evidence

- Change types include non-UI Rust reconstruction, tests and offline comparison.
- [Validation log](validation.txt) records the two replays, failures and test results.
- The full Foundation suite encountered missing `cgroup_v2` and
  `posix_recurrence` imports. The targeted writer suites passed.
  An earlier repository-wide [test attempt](../RE-012-node115-admission-diagnostics/validation.txt)
  failed in 79 of 1,793 files and predates this change.
- Only local synthetic files, tests and loopback were used. No captured
  process, public network, chain action, private key, hosted CI or container run.
