# RE-012 | Which allocation does a failed TCP vector report release?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`,
base `043140db1f03cf49f10d462436a5f385ad28abb3`. This extends the
[three line writers](../RE-012-node115-report-lines/README.md) and
[timestamp ownership](../RE-012-node115-report-timestamps/README.md).
The change is in [DailyLiner](../../../src/node115-base/src/daily_liner.rs),
shared by both TCP report tasks.

## Evidence

The traffic poll at `0x4781d12` and peer poll at `0x4785346` call
`0x476f920` and `0x476f4a0` respectively. Each complete 621-byte FDE
has the same five call-site ranges. The offsets below are decimal,
relative to the corresponding entry, with exclusive ends.

| Range | Landing | Behavior |
| --- | ---: | --- |
| 26–32 | 566 | Clock failed before the move. Free the incoming vector. |
| 80–258 | 583 | Bucket selection or open failed. Free the moved vector. |
| 258–266 | 512 | Dropping the old stream failed. Install the 80-byte replacement and continue to the moved vector cleanup. |
| 366–464 | 583 | Failure during framing or extra flush releases the moved vector. |
| 464–621 | None | No further local landing. |

Both normal and unwind paths scale capacity by 16 for traffic and 32
for peers. The frame calls at +374 are followed by timestamp publication.
The flag tests at `0x476faaf`, `0x476f62f` and `0x476f88e` compare
the byte at +170 to zero. Only a nonzero byte reaches the shared flag
through `0x64e0f88`, followed by another stream-presence check.

The [previous writer](daily-before.txt) used a bool. The new writer
keeps the flag as a byte with a zero test. Initialization and the
setter still use zero and one. A unit test uses synthetic values 2
and 255 to distinguish a nonzero test from equality with one. It
also removes the stream and checks that a later date runs no encoder,
creates no file and publishes no timestamp. These are boundary checks.
There is no evidence of an ordinary caller setting either unusual value.

Bucket calculation now produces the owned optional path before entering
`select_stream`. That helper owns replacement, the date/hour commit and
the borrow returned to the line attempt. This keeps the replacement
unwind distinct from the clock and moved-vector paths. The inferred
helper boundary is inlined. No original type or source name is claimed.

## Results

[check.py](check.py) follows the typed writer roots, native poll calls
and the three independent Rust poll edges. The comparison covers complete
STT_FUNC sections and FDEs. The [records](records.json) retain native
bytes, offsets in the decoded [compiler bytes](rebuilt.hex), operand
bindings, instruction differences and unmasked exception tables.

| Writer | Size | Raw equal | Equal outside relocations | Exception table |
| --- | ---: | ---: | ---: | ---: |
| Traffic | 621 | 573 | 569/569 | 36/36 |
| LZ4 peers | 621 | 573 | 569/569 | 36/36 |
| LZ4 total, previously counted | 521 | 481 | 477/477 | 24/24 |

All three use one stream build. Only four-byte PLT32 and GOTPCREL
operands with addend −4 are masked. Each is separately bound to a
callee, import or global. The controls reject 1615 instruction mutations
and 37 redirected references, including the already counted aggregate.
The earlier 625-byte attempts and their different exception tables
remain in the [original records](../RE-012-node115-report-lines/records.json).

The [compile-only roots](../RE-012-node115-report-lines/line.rs) retain
the timestamp result ABI. The ordinary linked build discards it, with
592, 592 and 496 bytes in this replay. It provides the caller and
payload checks. The clock, record opener, buffer flush and three JSON
framers differ in the isolated build. Their bytes are retained under
`other`. Only two new first-party windows qualify. Component identity
and the complete function denominator remain open.

## Reproduction

Run from the repository root in Bash with Linux x86-64, cached crates,
Rust 1.95.0 and Python 3.14.10. GNU objdump 2.47 was used in Intel
syntax without raw bytes over the target FDEs. Only reconstructed tests
were executed. Neither report driver nor captured binary was executed.

```bash
set -eu
p=research/work-items/RE-012-node115-report-vectors
j=research/work-items/RE-012-node115-report-json
l=research/work-items/RE-012-node115-report-lines
export RUSTFLAGS=-Csave-temps
export CARGO_TARGET_DIR="$PWD/$(mktemp -d work/transport-vectors.XXXXXX)"
cargo +1.95.0 build --offline --locked --release --features raw-value \
    --manifest-path "$j/Cargo.toml" --message-format=json > "$CARGO_TARGET_DIR.json"
python3 -B "$l/build.py" "$CARGO_TARGET_DIR" "$CARGO_TARGET_DIR.json" "$CARGO_TARGET_DIR/probe"
python3 -B "$p/check.py" "$CARGO_TARGET_DIR/probe" "$CARGO_TARGET_DIR"
unset RUSTFLAGS CARGO_TARGET_DIR
for flag in '' '--release'; do
    cargo +1.95.0 test --locked --offline --manifest-path src/node115-base/Cargo.toml \
        $flag --lib --test daily_liner --test liner_rotation --test record_writer
done
for flags in '' '--features tcp-reports' '--all-features' '--release --all-features'; do
    cargo +1.95.0 test --locked --offline --manifest-path src/net-utils/Cargo.toml $flags
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[Offline log excerpts](validation.txt) include the initial build and test
failures and the reruns. A concurrent Foundation change moved flush gate
initialization before Liner construction. The reruns include that change.
No chain action, public networking, hosted CI or container run.
