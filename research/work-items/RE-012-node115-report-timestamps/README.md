# RE-012 | When does a TCP reporter release its rows?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`,
base `043140db1f03cf49f10d462436a5f385ad28abb3`. This extends the
[report tasks](../RE-012-node115-report-timers/README.md) and
[endpoint serializers](../RE-012-node115-report-endpoints/README.md)
in [logs.rs](../../../src/net-utils/src/tcp/asynchronous/logs.rs).
Only static reads of the captured image were used.

## Ownership and timestamp

| Report | Poll transfer | Writer | Clock | Frame | Publish | Release rows |
| --- | --- | --- | --- | --- | --- | --- |
| Traffic | 0x4781d12 | 0x476f920 | 0x476f93a | 0x476fa96 | 0x476fa9b | 0x476faf0 |
| LZ4 peers | 0x4785346 | 0x476f4a0 | 0x476f4ba | 0x476f616 | 0x476f61b | 0x476f670 |
| LZ4 aggregate | 0x47853bd | 0x476f710 | 0x476f734 | 0x476f875 | 0x476f87a | No vector |

Each poll supplies a stack result in RDI, the writer in RSI and a
24-byte payload via RDX. The callee saves RDI in RBX and passes it
to `0x1629690`. It copies the resulting 8+4 bytes into the first tuple
field. The same value reaches rotation and the framer. Every normal
exit returns the saved address in RAX. This supports a NaiveDateTime
result. Neither poll reads it. A completed framing attempt stores
the time at writer +0x9c and +0xa4 before the optional flush. An
absent stream skips those stores.

Both vector releases follow that flush branch. Shifts of 4 and 5
supply the allocation sizes for 16-byte traffic and 32-byte LZ4 rows.
The [call-site tables](records.json) distinguish failure in the clock
before moving the vector from failure during rotation, framing or
flush. For example, traffic releases the incoming allocation at
`0x476fb56` or the moved allocation at `0x476fb67`. An unwind during
replacement first installs the prepared stream at `0x476fb20`.
The task landing at `0x4781e9f` skips a second vector release.
The aggregate landing at `0x4785510` checks whether the peer vector
was already consumed. The replay checks 17 call sites and their
cleanup destinations. It does not reconstruct the entire unwinder.

The [earlier writer](logs-before.txt) moved the payload into a temporary
inside the encode callback. The new writer keeps the tuple in scope
through the entire line attempt and returns its UTC sample. A test
serializes more than the 16 KiB file buffer and observes the file size
from the payload destructor. This failed before the change. A failed
encoder leaves no partial record and still updates the timestamp.
The next valid line checks recovery.

## Comparison

The three timestamp calls at `0x4774301`, `0x47740d1` and `0x4774859`
pass the address of the first tuple field. The 306-byte collect_str
body in the reporting build receives a formatting wrapper instead.
Keeping Chrono's Serialize entry, the direction string serializer,
a reservation for the actual traffic row type and JSON error cleanup
in a [separate compiler root](serializer.rs) reproduces the timestamp
entry and every method of the compact formatter at `0x6496c30`.
The table has size 24, alignment 8 and method slots at 0, 24, 32 and
40. The formatter failure location is serde_json/src/ser.rs, line
451, column 52. Source prefixes differ.

| Entry | Bytes | Raw equal | Equal outside relocations |
| --- | ---: | ---: | ---: |
| NaiveDateTime serializer 0x4779470 | 336 | 287 | 280/280 |
| Adapter drop 0x4779240 | 14 | 13 | 10/10 |
| String writer 0x4778550 | 16 | 12 | 12/12 |
| Format dispatch 0x4779220 | 19 | 11 | 11/11 |
| Character writer 0x4779170, already counted | 162 | 158 | 158/158 |

[Replay](proof.py) compares complete target FDEs and object STT_FUNC
sections. [Raw compiler bytes](rebuilt.hex) use offsets after hex
decoding. Only four bytes per PC32, PLT32 or GOTPCREL operand are masked.
The 471 single-byte changes and 19 redirected operands include the
previously counted character writer. Each must fail its respective
comparison or binding. Only 385 new dependency bytes qualify. The
separate root emits a 15-byte display trampoline and a 127-byte
reservation helper where the reporting build reproduces 81 and 142
bytes. Error drops and other referenced functions can differ as well.
This is evidence across compiler contexts, with no first-party gain.

The current polls are 435 and 486 bytes against 1673 and 1828. The
three separate Rust writers are 168, 168 and 86 bytes against 621,
621 and 521. The rebuilt functions delegate rotation and framing to
DailyLiner and omit the unused return register move. Those five
mismatches and the alternate 391- and 442-byte polls are retained.
The earlier negative results are still available in their packets.

## Reproduction

Use Linux x86-64, rustc 1.95.0, LLVM 22.1.2, Python 3.14.10 and the
cached crates. GNU objdump 2.47 was used with Intel syntax and no raw
instruction bytes over the FDE ranges. The [comparison lock](../RE-012-node115-report-endpoints/Cargo.lock)
and the [alternate lock](../RE-012-node115-tcp-reports/Cargo.lock)
are unchanged. From the repository root with Bash, build twice.

```bash
set -eu
prefix=research/work-items/RE-012-node115
p=$prefix-report-timestamps
mkdir -p work
cargo +1.95.0 run --offline --locked --manifest-path "$prefix-lz4-timing/Cargo.toml" --example elapsed > work/stamp-elapsed.txt
for pass in a b; do
  (
    export RUSTFLAGS=-Csave-temps
    new=$PWD/work/report-stamp-$pass
    other=$PWD/work/report-alt-$pass
    export CARGO_TARGET_DIR=$new
    cargo +1.95.0 build --release --offline --locked --manifest-path "$prefix-report-endpoints/Cargo.toml" \
      --message-format=json > "$new.json"
    export CARGO_TARGET_DIR=$other
    for name in tcp-stream-polls tcp-reports; do
      cargo +1.95.0 build --release --bins --offline --locked --manifest-path "$prefix-$name/Cargo.toml"
    done
    python3 -B "$p/proof.py" "$new" "$new.json" "$other"
    python3 -B "$prefix-tcp-stream-polls/verify.py" "$other"
    cargo +1.95.0 rustc --release --offline --locked --manifest-path "$prefix-registry-keys/Cargo.toml" \
      -- -Cllvm-args=-inline-threshold=205 -Cllvm-args=-inlinehint-threshold=205
    python3 -B "$prefix-registry-keys/replay.py" "$other"
    cargo +1.95.0 rustc --release --offline --locked --manifest-path "$prefix-lz4-timing/Cargo.toml"
    python3 -B "$prefix-lz4-timing/proof.py" "$other" --fixture work/stamp-elapsed.txt
  )
done
for flags in '--features tcp-reports' '--all-features' '--release --all-features'; do
  cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml $flags
done
for name in first_party_byte_census_115 node115_catalogue '*transport*115'; do
  python3 -B -m unittest discover -s tests -p "test_$name.py"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The earlier timer, sort, endpoint and reporting replays pin offsets
from before the timestamp change. The first failed checks are in the
[log](validation.txt). The current proof follows the new edges in both
build profiles and rechecks prior body hashes, bytes, extents, comparison
results and relocation fields. To reproduce the original callers as well,
use the archived input in a temporary copy.

```bash
set -eu
prefix=research/work-items/RE-012-node115
tree=$(mktemp -d work/report-before.XXXXXX)
mkdir -p "$tree/src/net-utils" "$tree/research/work-items"
for crate in "$PWD"/src/*; do
  if [ "${crate##*/}" != net-utils ]; then ln -s "$crate" "$tree/src/"; fi
done
cp -r src/net-utils/{src,Cargo.toml} "$tree/src/net-utils/"
cp "$prefix-report-timestamps/logs-before.txt" "$tree/src/net-utils/src/tcp/asynchronous/logs.rs"
for root in report-timers report-endpoints tcp-reports; do
  cp -r "$prefix-$root" "$tree/research/work-items/"
done
export RUSTFLAGS=-Csave-temps
for root in report-timers report-endpoints tcp-reports; do
  export CARGO_TARGET_DIR=$PWD/work/before-$root
  cargo +1.95.0 build --release --offline --locked --manifest-path "$tree/$prefix-$root/Cargo.toml"
  if [ "$root" = tcp-reports ]; then
    python3 -B "$prefix-tcp-reports/replay.py" "$CARGO_TARGET_DIR"
  else
    python3 -B "$prefix-report-timers/proof.py" "$CARGO_TARGET_DIR"
    python3 -B "$prefix-traffic-sort/proof.py" "$CARGO_TARGET_DIR"
    if [ "$root" = report-endpoints ]; then python3 -B "$prefix-$root/proof.py" "$CARGO_TARGET_DIR"; fi
  fi
done
```

## Evidence

- Change types: non-ui
- Test results: [Offline validation](validation.txt) covers both builds and the regression, reporting and all-feature suites. An [earlier repository-wide test](../RE-012-node115-admission-diagnostics/validation.txt) had failures in 79 of 1,793 files and predates this change.
- Proof of change: The earlier destructor observed an unwritten file. The new one sees the complete line and the returned UTC value agrees with both the file and the writer.
- Runtime logs: [Local tests](validation.txt) use disposable files, loopback and synthetic data. No captured process, public networking, chain action, key, hosted CI or container run.
