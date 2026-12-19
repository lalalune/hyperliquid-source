# RE-012 | What reaches the TCP LZ4 timing observer?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3`, with the
[stream polls](../RE-012-node115-tcp-stream-polls/README.md),
[report tasks](../RE-012-node115-tcp-reports/README.md) and
[greeting writer](../RE-012-node115-greeting-write/README.md).
The [replay](proof.py) verifies these findings statically. The
[in-memory exercise](examples/elapsed.rs) runs reconstructed Rust only.

## From codec to timing key

* The successful read at `0x2b79b7d` reaches the second clock and
  `0x2b79c3b`. The error arm at `0x2b79af1` bypasses the update.
  The two writer paths reach `0x5ab5f70` and `0x2b7a696` before
  socket I/O. The latter calls the clock at `0x2b7a358` and
  `0x2b7a5e1` around compression and shrinking. `0x2b7a625`
  subtracts. A backwards reading gives zero. Otherwise the clock
  difference is nanoseconds divided by 1e9 plus whole seconds. A
  Duration cannot reach the positive-infinity guard at `0x2b7a678`.
* At `0x47855d8` the three atomic operations charge uncompressed
  bytes, encoded bytes and one block. Only then does `0x47855f7`
  call `0x1562120` with 50. This is also the helper called at
  `0x4784c35` after IP admission. Here a false result exits before
  the timing lock. Both DIV paths test remainder zero. The selection
  uses a full-width random word. No claim of identical RNG state.
* On selection the lock at `0x64fdc70` protects the entry through
  the observer call. The hit at `0x47856eb` skips construction.
  Direction and port at record +26 and +24 become key +0 and +2.
  The two comparisons at `0x47856b0` and `0x47856ba` and two key
  stores at `0x4785858` and `0x4785860` cover these fields.
  `0x4785646` and the growth loops at `0x4764bfb` and `0x4764d80`
  all call `0x4767440`. This routine loads one byte and one
  little-endian word, writing eight bytes for direction and two for
  port to `0x4767140`. Thus different IPs share the same timing
  history. The [byte counter keys](../RE-012-node115-registry-keys/README.md)
  include the IP. Draining them leaves timing history intact.

## Constructor and update

On a miss `0x4785701` chooses `in` or `out`. The template at
`0x44f828` produces e.g. `tcp_lz4/in_4002`. The port predicate at
`0x478576f` selects 0.05 for 4002 and 4004 and 0.001 for all other
u16 ports. The replay exhausts both the target and compiled selectors
and checks their data. The constructor receives mode one. It calls
`0x15474d0` through slot `0x64e1008`, multiplies by the factor from
`0x4671d0` and stores the result at +0x218. The factor is 1 for 18
configuration names and 5 for 61. See the [name binding](../RE-015-scheduled-observer-115/README.md).

The caller stores one at +0x25c, tag one at +0 and 0.5 at +8.
`0x47858b9` supplies count one and restores elapsed seconds in XMM0.
The [observer](../RE-001-node115-foundation-observer/README.md)
checks +0x25c at `0x15475b1`. Each selected block therefore
contributes 50 to the count and one raw sample. The first window
ends strictly after 30 seconds. The previous window's count and
calls survive the reset. The secondary 0.5 is independent of name
scaling. No compression-ratio warning follows from this field.

The [stream](../../../src/net-utils/src/tcp/asynchronous.rs) now
times both codecs with `tcp-reports`. The [timing module](../../../src/net-utils/src/tcp/asynchronous/timing.rs)
uses the same [draw](../../../src/net-utils/src/ip_semaphore.rs)
as IP admission and the shared ObserverStats. Its read-only snapshot
takes the resolved AwsName. It applies the factor when displaying the
setting, avoiding implicit access to the node's home directory. The
binary computes the setting at construction. The observed aggregation
does not consume that setting. The mode byte, downstream alert
behavior, full 0x260-byte observer layout and persistence remain open.
No background task is needed for these snapshots.

## Comparisons

Two release builds reproduced the complete 376-byte hash FDE at
`0x4767440`. Of these, 360 bytes match raw and all 360 outside two
PC32 constant displacements and two PLT32 calls agree. The replay
checks both 16-byte constants and both targets. Each displacement
mutation passes the byte mask and fails binding. A bit flip at every
other position fails the byte comparison. The 471-byte hash writer
also matches raw and was already counted in Foundation.

Only the new hash contributes aligned dependency bytes. The timing
update measures 837 bytes against 1,098 and growth measures 1,614
against 2,811. The draw is 460 against 469 in this driver. The common
observer method is 1,851 against 5,747. All four negatives remain
in the [records](records.json) and [raw output](rebuilt.hex).
The [first trial](initial.json) put the random draw into the caller
and used a separate timing method. Sharing the existing helper restores
the distinct call and the tested boolean. The two enclosing codec polls
are path anchors only. The object labels omit private disambiguators.
Linked positions, TLS, allocator calls, helper bodies, data and unwind
metadata remain distinct gaps. No change to transport identity or
claim of a complete denominator.

## Reproduce

Linux x86-64, Rust 1.95.0 and LLVM 22.1.2, Python 3.14.10, GNU
objdump 2.47 with `-d -Mintel --no-show-raw-insn` over the relevant
FDEs. Use the repository root and cached Cargo packages.

```bash
set -eu
p=research/work-items/RE-012-node115-lz4-timing
mkdir -p work
cargo +1.95.0 run --offline --locked --manifest-path "$p/Cargo.toml" \
  --example elapsed > work/lz4-elapsed.txt
for dir in work/lz4-a work/lz4-b; do
  RUSTFLAGS=-Csave-temps CARGO_TARGET_DIR="$dir" cargo +1.95.0 rustc \
    --release --offline --locked --manifest-path "$p/Cargo.toml"
  python3 -B "$p/proof.py" "$dir" --fixture work/lz4-elapsed.txt
done
for opts in '' '--features async-tcp' '--features tcp-reports' '--all-features' '--release --all-features'; do
  cargo +1.95.0 test --manifest-path src/net-utils/Cargo.toml --offline --locked $opts
done
(cd "$p" && sha256sum -c --quiet MANIFEST.sha256)
```

## Prior builds

The 32-unit report driver inlined the IPv4 serializer after these
changes. The earlier lock implementation alone did not reverse that
change. With 48 net-utils units the driver reproduced all six complete
comparisons and all three negative bodies without changing their records.
The [getter driver](../RE-012-node115-registry-keys/src/main.rs) imports
the same admission module to resolve the newly shared call.

A concurrent change to the Foundation lock callback affected the
admission build. With the current lock, 15 driver codegen units reproduce
the [23 registry comparisons](../RE-012-node115-ip-prune/README.md).
The historical diagnostics check still expects a call to with_tracking
at offset 90. Its original input predates the change to that callback.
The following isolated build verifies those records and the registry
with the [original lock](lock-id-for-diagnostics.txt). The same check
passed with the [previous feature guard](ip-before-timing.txt) and the
current one. The historical inputs are offline fixtures only.

```bash
set -eu
prefix=research/work-items/RE-012-node115
p=$prefix-lz4-timing
admit=$prefix-ip-admission
tree=$(mktemp -d work/lz4-prior.XXXXXX)
mkdir -p "$tree/src/node115-base" "$tree/research/work-items"
for src in "$PWD"/src/*; do
  if [ "${src##*/}" != node115-base ]; then ln -s "$src" "$tree/src/"; fi
done
cp -r src/node115-base/{src,Cargo.toml} "$tree/src/node115-base/"
ln -s "$PWD/src/node115-base/vendor" "$tree/src/node115-base/vendor"
cp "$p/lock-id-for-diagnostics.txt" "$tree/src/node115-base/src/lock_id.rs"
cp -r "$admit" "$tree/research/work-items/"
out="$PWD/$tree/out"
(cd "$tree" && CARGO_TARGET_DIR="$out" RUSTFLAGS=-Csave-temps \
  cargo +1.95.0 rustc --release --offline --locked --manifest-path "$admit/Cargo.toml" \
  --bin ip-admission -- --remap-path-prefix=src/../../../../src/net-utils=net_utils)
python3 -B "$prefix-admission-diagnostics/check.py" "$out"
python3 -B "$prefix-ip-prune/registry.py" "$out"
```

## Evidence

- Change types: non-ui
- Test results: [Offline output](validation.txt) includes 45 default, 88 async, 96 reporting and 134 all-feature transport tests. All features passed in debug and release. Six Foundation observer tests and ten configuration tests also passed. The [earlier broad run](../RE-012-node115-admission-diagnostics/validation.txt) had failures in 79 of 1,793 files and predates this work.
- Proof of change: The [exercise](examples/elapsed.rs) uses the real stream source with a deterministic decision at the RNG boundary. Raw frames and malformed compressed input make no draw. A compressed write to a closed peer does. Seven draws produce five selections, seven IP rows and two timing keys. The replay checks the resulting factors against all 79 native entries. A changed factor is rejected.
- Runtime logs: [Validation](validation.txt) includes the two builds, Rust suites, earlier failures, helper controls and in-memory runs. No captured executable, public network, private key, chain action, hosted CI or container execution.

## Dependency pin (2026-12-19, #3911)

net-utils requires serde_json `=1.0.152` since `f7273efdcd`, so the
`=1.0.154` dev-dependency stopped `cargo build --locked`. It now uses the
in-repo 1.0.152 copy through `[patch.crates-io]`; see the
[rw-observers rebuild](../RE-012-node115-rw-observers/README.md#rebuild-on-main-2026-12-19-3911-blocker-fix).
The release build succeeds again. On current main `proof.py` stops at the
`Compression::record` relocation (offset 4395) and the `elapsed` example
no longer compiles against `src/net-utils` (`listener`, `Observer`
imports); both are source drift and remain open. Records are unchanged.

### Source drift recorded (2026-12-19, #3911)

The failure is source drift, not a codegen-unit partition. With 16,
24, 28, 32, 36, 40, 48 and 64 net-utils units on main (`3e733c7ec3`),
`proof.py` stops at the same relocation. At `d27d6fa9f` (December 13)
the packet builds `--locked` and `proof.py` passes. The squashed root
`e9035485ce` no longer resolves serde_json, so the change cannot be
bisected through the December 17 import. On main, at 32 units:

* Read path. `d073ee6c1e` (RE-012 #3911 RPC alert path) moved
  `decompress_size_prepended` into a separate `#[inline(never)] fn
  decode_block`. In the 4,738-byte `FrameRead::read_bytes` poll the
  clock, codec, clock, `sub_timespec`, constant and `Compression::record`
  relocations moved from 4018, 4049, 4249, 4303, 4347 and 4395 to 4010,
  4041 (`decode_block`), 4183, 4237, 4281 and 4329. The spacing is the
  same except codec to second clock, which is now 142 bytes instead of 200.
* Write path. `Stream::write_timed` (3,588 bytes) now inlines
  `compress_prepend_size`. Between the clocks at 259 and 941 it calls
  `net_utils::lz4::compress_block` at 463 and 827.
  `sub_timespec` is at 1009, the constants at 1053 and the record at 1099.
* Recorder. A scratch copy of `proof.py` with only the offsets above
  replaced passes all path checks (shared recorder, two clock readings
  per path, codec helper, three constants against #115). It then stops at
  `Compression::record`. That body is now 1,095 bytes, not 837. It calls
  `ip_semaphore::timing::sample_one_in` at +56, not +60. It inlines
  `ip_semaphore::observer::Observer::new` (+486) instead of calling
  `Timing::new` at +318. Its update goes to
  `ip_semaphore::observer::Observer::record` at +771, not to
  `ObserverStats::record` at +509.
* The `elapsed` example includes the stream sources through `#[path]`.
  It fails because `asynchronous.rs` now imports
  `LZ4_STATS_WINDOW_SECS`, `TRAFFIC_RECORDER_WINDOW_SECS` and `listener`
  from the parent module.

The native-side facts are unchanged. Only the rebuilt side moved.
Restoring the proof needs a reviewed second layout of the recorder
comparison and an updated example shim. That is a re-verification,
not a pin refresh, and this note does not do it. `records.json`,
`rebuilt.hex` and `proof.py` are unchanged, and no window or gate
changes.
