# RE-012 | What survives a pending frame write?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Transport, source base `043140db1f03cf49f10d462436a5f385ad28abb3`
with the [client diagnostic](../RE-012-node115-client-diagnostics/README.md)
and earlier TCP work. Scope covers the [client write](../../../src/net-utils/src/tcp/client.rs),
[asynchronous frame writer](../../../src/net-utils/src/tcp/asynchronous.rs),
[shared deadline](../../../src/net-utils/src/tcp/deadline.rs) and
[LZ4 allocation](../../../src/net-utils/src/lz4.rs). The question arose
from the 97-byte and 124-byte negative cleanup comparisons in the
[deadline packet](../RE-012-node115-client-deadlines/records.json).

## Native observations

The [static replay](replay.py) checks 45 selected calls, 20 instruction
spans, six source coordinates and both release profiles. [Records](records.json)
retain the complete compared FDEs and the selected caller bytes.

* The queued sender calls the outer client poll at `0x5a7fe1a`. A pending
  write has two live states, at +0xb00 and +0xaf9 in the write future.
  The unwind edge at `0x5a801e0` reaches `0x5a5c270`. When both states
  equal three, the label at +0x40 outlives the operation at +0x58. On
  error the outer client releases the previous stream through `0x5b26b00`
  and writes the empty tag at `0x5ab3658`.
* The mode byte starts at zero at `0x5ab2edc..0x5ab2ee7`. The nonzero
  path at `0x5ab3406` clears compression and enters `0x5ab5be0` directly.
  The zero path calls `0x5ab6ce0` with a clear option tag. Its inactive
  payload is 60.0. A second caller at `0x5a646f9` uses the same policy.
  At `0x5ab6d0e..38`, length at least 1,025 and a low port word outside
  3998 and 3999 select compression. The four table entries encode offsets
  34, 204, 191 and 119 within this function. The two panic paths cite
  net_utils/src/tcp/write.rs line 15, column 120.
* At `0x5ab5c58` a checked multiplication by 110 precedes division by
  100. The allocation adds 24 bytes. The four-byte little-endian length
  precedes the compressed block. The two table sizes switch at 65,535.
  At `0x5ab5e92` the short result is reallocated to its used length.
  The raw path at `0x5ab5d84` sets the high-bit sentinel and uses the
  borrowed payload. The conditional body at +0x40 survives while the
  wire buffer at +0x58 owns the big-endian length, flag and selected bytes.
  Cleanup at `0x5a59590` releases the pending chunk, the wire buffer and
  only then the owned body. The unwind branch retains the same ordering.
* Each chunk spans up to 4,000,000 bytes of the combined frame. The
  count at +0x88 and ordinal at +0xb0 are borrowed at `0x5ab6aaf`.
  A fresh transfer deadline encloses each write. The zero tag selects
  20.0 at `0x459b70`. The other path retains the supplied seconds.
  At `0x5ab6796` the requested-byte count increases once before the
  short-write loop at `0x5ab67ec`. On expiry `0x5ab6952` loads the
  template at `0x4326d0`, and `0x5ab6961` formats the nine-byte label
  at `0x93c5ec` and Tokio's Elapsed display. The emitted error reads
  `lu::timeout tcp_chunk: deadline has elapsed`. An inner I/O error
  uses the separate conversion at `0x5ab6854`.

## Implementation and limits

The inferred private raw mode is exercised by a local test. No caller
starting the public client write in that mode has been identified. Raw
data uses a borrowed Cow. The compressed buffer is owned until completion
or drop. The public stream interface accepts Option<Duration> and converts
to seconds before entering the timed writer. Very large duration values
can lose precision. The client and stream share the measured transfer
wrapper. A test pauses after 3,999,999 bytes, frees one byte, and verifies
that the last five bytes receive a fresh deadline and are charged once.
The fixture allows two milliseconds for Tokio to service the wakeup.
A separate test checks that the real I/O error stays downcastable.

The allocation change invalidated the compressor packet's source hash.
The [frozen debug and release comparison](../transport-lz4-compress-driver-115/compare_blocks.py)
reproduced all 182 reference blocks before updating that source entry.
Its original comparison results are unchanged.

The compressor retains its existing u32 input guard. The target stores
a truncated inner length and separately checks the selected wire length.
Inputs beyond u32, sampled codec timing, allocation failure, the original
Tokio graph, unwind metadata and full component identity remain unresolved.
No timing or memory performance result is claimed.

## Whole-function comparisons

| Entry | Role | Profile | Bytes | Equal raw |
| --- | --- | --- | ---: | ---: |
| 0x5ab6ce0 | Automatic write policy | single | 267 | 230 |
| 0x5a5c270 | Outer client drop | multi | 102 | 89 |
| 0x5a3bb10 | Inner client drop | multi | 93 | 82 |
| 0x5a419b0 | Write operation drop | multi | 51 | 48 |
| 0x5a47f20 | Transfer wrapper drop | multi | 202 | 189 |
| 0x5a483f0 | Measurement drop | multi | 109 | 99 |
| 0x5a44d30 | Timeout drop | multi | 174 | 148 |
| 0x5a59590 | Frame and body drop | multi | 160 | 138 |
| 0x5a47700 | Chunk wrapper drop | multi | 141 | 125 |
| 0x5a47a00 | Chunk measurement drop | multi | 119 | 103 |

Only the 267-byte policy counts as first-party. Nine core drop functions
add 1,151 dependency bytes. Across both profiles the comparison covers
1,418 bytes, 1,251 equal raw, 1,198/1,198 equal outside 55 four-byte
PC32, PLT32 or GOTPCREL fields. No complete body is raw-equal.
[Object bytes](rebuilt.hex) use decoded offsets in record order followed
by the unequal extents. Each source body is a complete STT_FUNC. Checks
include helper edges, switch entries, target slots and both limited
display adapters from the previous packet. Location strings and line
numbers differ across builds. The single-unit frame destructor has 155
bytes while the multi-unit one has 160. The single-unit policy calls
the former. This packet does not imply a single linked image matches.

[Earlier trials](controls.json) retained 263- and 265-byte policy
functions with short-circuit predicates. Combining all three checks in
one expression recovered the native arithmetic. Moving socket invalidation
to the outer client resolved the six field differences in the inner
93-byte destructor. The client poll now has 2,968 bytes against 3,053,
and the inner frame writer has 3,819 against 4,348 in the single-unit
build. The multi-unit driver yields 1,899 and 3,030 respectively, and
inlines the inner poll in a 3,027-byte policy. Neither unequal pair
receives byte credit.

The [typed greeting comparison](../RE-012-node115-greeting-write/README.md)
identified the initialized 60-second field beside the clear selector.
Retaining both fields changes the single-unit client calls from offsets
1,591 and 1,792 to 1,608 and 1,826. The [controls](controls.json) retain
the former 2,934-byte negative. All ten previously matched instruction
sequences, including the 267-byte policy, are byte-for-byte unchanged.
The [current offline output](../RE-012-node115-greeting-write/validation.txt)
supplements the original log below.

## Verification

Rust 1.95.0, LLVM 22.1.2, Python 3.14.10 and GNU objdump 2.47 with
`-d -Mintel --no-show-raw-insn` on the selected FDEs. The [driver](src/main.rs)
keeps the client, queued sender and frame entry points. It is compiled only.
The [manifest](Cargo.toml) sets ThinLTO, overflow checks and 24 net-utils
codegen units. Single and multi refer to the driver. Use the offline
lockfile and two distinct target directories.

```bash
set -eu
p=research/work-items/RE-012-node115-chunk-write
a=work/transport115/clean
b=work/transport115/clean2
for multi in "$a" "$b"; do
  if [ "$multi" = "$a" ]; then single=$b; else single=$a; fi
  CARGO_TARGET_DIR="$single" RUSTFLAGS=-Csave-temps cargo +1.95.0 rustc \
    --manifest-path "$p/Cargo.toml" --offline --locked --release -- -Ccodegen-units=1
  CARGO_TARGET_DIR="$multi" RUSTFLAGS=-Csave-temps cargo +1.95.0 rustc \
    --manifest-path "$p/Cargo.toml" --offline --locked --release
  python3 -B "$p/replay.py" "$multi" "$single"
done
for opts in '' '--all-features' '--release --all-features'; do
  cargo +1.95.0 test --manifest-path src/net-utils/Cargo.toml --offline --locked $opts
done
(cd "$p" && sha256sum -c --quiet MANIFEST.sha256)
```

### Earlier client replays

The previous client, deadline and stream inputs are retained as data.
Use a fresh ignored directory to restore the earlier module boundary.
The original diagnostic and deadline object records are unchanged.

```bash
set -eu
p=research/work-items/RE-012-node115-chunk-write
d=research/work-items/RE-012-node115-client-deadlines
b=research/work-items/RE-012-node115-client-diagnostics
tree=work/transport115/pre-chunk
mkdir -p "$tree/src/net-utils" "$tree/research/work-items"
for dep in "$PWD"/src/*; do
  if [ "${dep##*/}" != net-utils ]; then ln -s "$dep" "$tree/src/"; fi
done
cp -r src/net-utils/{src,Cargo.toml} "$tree/src/net-utils/"
cp -r "$d" "$tree/research/work-items/"
target="$tree/src/net-utils/src/tcp"
cp "$p/client-before-chunks.txt" "$target/client.rs"
cp "$p/deadline-before-chunks.txt" "$target/client/deadline.rs"
cp "$p/stream-before-chunks.txt" "$target/asynchronous.rs"
sed -i '/^pub mod peer;$/ {n;N;N;N;d;}' "$target.rs"
sed -i '/^mod deadline;$/d' "$target.rs"
sed -i '/^pub mod asynchronous;$/ {n;d;}' "$target.rs"
for out in work/transport115/clean2 work/transport115/clean; do
  CARGO_TARGET_DIR="$out" RUSTFLAGS=-Csave-temps cargo +1.95.0 rustc \
    --release --offline --locked --manifest-path "$tree/$d/Cargo.toml"
  python3 -B "$b/trace.py" "$out"
  python3 -B "$d/replay.py" "$out"
done
```

The registry probe compiled the stream module directly and failed with
E0432 after the writer began using the compressor and shared deadline.
The [probe](../RE-012-node115-registry-keys/src/main.rs) now imports
both. The peer selector replay stopped at its hardcoded Duration niche.
It now verifies both [new option stores](../RE-012-node115-receive-select/seconds-driver.json)
and the frame calls. The original selector comparison bytes still agree.

## Evidence

- Change types: non-ui
- Test results: [Offline checks](validation.txt) cover 45 default tests and 109 tests with all features in each of debug and release. The [earlier broad run](../RE-012-node115-admission-diagnostics/validation.txt) had failures in 79 of 1,793 files and predates this change.
- Proof of change: Four stalled-writer checks reproduced the bare error before the fix. All four now pass. Both build pairs reproduce the 10 functions and reject 1,198 changed instruction bytes, 55 redirects and four switch mutations.
- Runtime logs: [Excerpts](validation.txt) include synthetic clocks, local in-memory and loopback tests and static comparison output. No captured execution, public networking, credentials or chain activity.

## Update: 0x5ab5be0 matched

The [write poll packet](../RE-012-node115-tcp-write-polls/README.md) rebuilds the
4,348-byte inner frame writer 0x5ab5be0 with an equal LSDA call-site table and placed
relocation fields. Its window `node115-fp-chunk-write-5ab5be0` now uses that body and keeps
the 3,819-byte rebuild above as `prior_candidate`. The client poll 0x5ab2e60 remains unequal.
