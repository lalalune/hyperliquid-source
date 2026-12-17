# RE-012 | How do TCP reports terminate a full JSON buffer?

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3` with the [listed sources](MANIFEST.sha256).
Static ELF reads and offline Rust tests. The question covers traffic,
LZ4 peer and LZ4 total frames after stream selection. The
[earlier comparisons](../RE-012-node115-report-lines/records.json)
of 547, 547 and 1,029 bytes remain available.

## Data flow

The [caller checks](../RE-012-node115-report-vectors/check.py) follow
the report polls to all three writers. Their calls at `0x476fa96`,
`0x476f616` and `0x476f875` pass the selected writer, a time snapshot
and a borrowed tuple. The traffic and peer frames have the same
instructions outside relocations. At `0x477433b` traffic selects
`0x47775c0`. At `0x477410b` the peer frame selects `0x4776de0`.
The total frame calls `0x4776000` twice and uses the f64 writer through
`0x64e13d0`. All three use `0x4779470` for the timestamp.

At `0x47742c4` the traffic frame requests 128 bytes. Encoding starts
with `[`. On error the partial allocation is released at `0x4774358`
before the error is inspected at `0x477435e`. On success `0x47743da`
keeps the length in r12. The comparison at `0x4774400` takes the full
buffer to `0x4774487`, which calls `0x14cac50` with one additional
byte. After growth, `0x477448c` reloads the data pointer and `0x4774491`
reloads the length into rax. At `0x4774405` the LF store uses this
reloaded index. The outgoing byte count uses the saved length plus one.
The peer frame stores LF at `0x47741d5`. At `0x4774aa5` the total frame
uses rax for the index and increments the preserved r15. All three
pass a slice to `0x14c37f0` and free the buffer on return.

This particular split is present in Rust 1.95.0 `String::push`. The
method saves the original length, reserves the UTF-8 width, encodes
at the current end and sets the length from the original value.
The [transport caller](../../../src/net-utils/src/tcp/asynchronous/logs.rs)
uses `serde_json::to_string`. The [text API](../../../src/node115-base/src/daily_liner.rs)
uses this single-character append. Existing byte-oriented callers retain
their encoder interface. The original type and method names are inferred.
An independent [test](../../../src/net-utils/src/tcp/asynchronous/logs.rs)
covers 127, 128 and 129 encoded bytes with a two-byte character and an
escaped newline. It checks which output exactly fills the allocation,
then compares the whole file with three LF-terminated records. Error
and lifetime tests exercise a failed serializer and a 32 KiB row.

## Static comparison

[The build](build.py) compiles the production frame body with module
visibility, the private key and serialization implementation, and the
production encode expression borrowing the tuple directly. The
[three typed function pointers](frame.rs) retain the payload order and
the shared timestamp serializer. Rust 1.95.0, three codegen units,
ThinLTO, PIE, overflow checks and the locked jemalloc allocator are
used. GNU objdump 2.47 used `-d -Mintel --no-show-raw-insn` over
the complete FDEs. The [replay](proof.py) checks complete STT_FUNC
sections and retains [raw compiler bytes](rebuilt.hex) with offsets
in the decoded stream and [raw target bytes and bindings](records.json).

| Frame | Bytes | Raw equal | Equal outside fields | Fields | Unmasked LSDA |
| --- | ---: | ---: | ---: | ---: | ---: |
| Traffic `0x47742b0` | 555 | 507 | 499/499 | 14 | 40/40 |
| LZ4 peers `0x4774080` | 555 | 508 | 499/499 | 14 | 40/40 |
| LZ4 total `0x4774800` | 1,103 | 1,018 | 1,003/1,003 | 25 | 52/52 |

Each mask is a four-byte PC32, PLT32 or GOTPCREL field with addend −4.
Every operand is checked against its destination, including the
`serde_json` unreachable message and `src/ser.rs` line 510 column 42.
The local and vendor path prefixes differ. The two reserve sites
`0x4787e90` and `0x14cac50` resolve to the same rebuilt helper. Their
individual 142-byte bodies both qualify. This leaves the original
partition and address layout open. The 171-byte writer and 553-byte
integer element also qualify. No helper receives new credit.

Redirecting each of 53 operands and changing each of 2,001 unmasked
bytes separately is rejected. Substituting CR for LF changes precisely
offsets 345, 345 and 681 in the respective functions. Appending a
one-byte string slice instead produces 560, 560 and 1,102 bytes.
The original and control objects and unmodified exception tables are
compared in two independent directories. The LSDA rows place LF growth
and the write under the same cleanup in each function.

The outer writer build rechecks the 621, 621 and 521 byte matches,
but emits 551, 551 and 1,095 byte framers. The Cargo build from the
actual poll vtables inlines the record writer and emits 631, 631
and 1,194 bytes. All six results are retained. In the focused build
the timestamp, two sequence serializers and I/O error cleanup also
differ. No linked-image or transport-wide identity is claimed.
[Earlier source files](daily-before.txt) and [log writer](logs-before.txt)
preserve the historical inputs of the vector and related comparisons.

## Offline reproduction

Run in Bash from the root with cached crates. The compile-only probes
and the captured executable are never run. [Log excerpts](validation.txt)
also include the focused tests.

```bash
set -eu
p=research/work-items/RE-012-node115-json-framing
j=research/work-items/RE-012-node115-report-json
l=research/work-items/RE-012-node115-report-lines
mkdir -p work
d=$(mktemp -d "$PWD/work/json-framing.XXXXXX")
export CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=2 CARGO_PROFILE_TEST_DEBUG=0
for v in a b; do
    RUSTFLAGS=-Csave-temps CARGO_TARGET_DIR="$d/locked-$v" cargo +1.95.0 build \
        --locked --offline --release --features raw-value --manifest-path "$j/Cargo.toml" \
        --message-format=json >"$d/$v.json"
    python3 -B "$l/build.py" "$d/locked-$v" "$d/$v.json" "$d/writers-$v"
    python3 -B "$p/build.py" "$d/$v.json" "$d/exact-$v"
    for control in cr str; do
        python3 -B "$p/build.py" "$d/$v.json" "$d/$control-$v" --control "$control"
    done
    python3 -B "$p/proof.py" "$d" "$v"
done
export CARGO_TARGET_DIR="$d/tests"
for opts in '' '--features tcp-reports' '--all-features' '--release --all-features'; do
    cargo +1.95.0 test --locked --offline --manifest-path src/net-utils/Cargo.toml $opts
done
for opts in '' '--release'; do
    cargo +1.95.0 test --locked --offline --manifest-path src/node115-base/Cargo.toml \
        --lib --test daily_liner --test liner_rotation --test record_writer $opts
done
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
```
