# RE-012 | What does the IP multiplier read and write on disk?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This extends [the rate config tracker](../RE-012-node115-rate-config/README.md)
with its JSON file specialization. It touches the optional `rate-files`
feature of `net-utils`, [the tracker](../../../src/net-utils/src/rate_config.rs),
[its store](../../../src/net-utils/src/rate_config/file.rs) and
[offline tests](../../../src/net-utils/src/rate_config/file_tests.rs).
It exposes the existing [regular-file probe](../../../src/node115-base/src/daily_liner.rs)
for the same #115 entry. The caller supplies an already resolved node
home and the diagnostic sink to `rate_config::file::open`. Its return
value can be passed directly to `RateBuckets::new`.

## Which prefix and field?

At `0x478429a` the relative slot `0x64e0918` resolves to `0x64f06c0`.
The first format argument points 24 bytes into this global. Its formatter
at `0x4782240` reads the owned string pointer and length at +8 and +16.
The second argument at `0x453aa0` has zero length. The third refers to
`ip_rate_limiter_alert_config`. Together with the format record at
`0x43ec01` this gives
`{home}/file_mod_time_tracker/ip_rate_limiter_alert_config.json`.
The temporary path factory uses the same global and offset at
`0x1502fcf` and `0x1502fe2`. The value of that string at runtime
is outside this reconstruction.

The initial reader at `0x47735e0` and the reload reader at `0x50dd140`
both call the path-copy helper at `0x1500c10`, the regular-file check
at `0x1500d20` and the text reader at `0x5ca4940`. The specialized path
ends in `.json`. The other extension branch is outside this API.

| Operation | Initial load | Reload |
| --- | --- | --- |
| JSON entry | `0x47798c0` | `0x5257fc0` |
| Structure decoder | `0x477ad40` | `0x526d450` |
| Array and object dispatch | `0x477adb9`, `0x477adc2` | `0x526d4c2`, `0x526d4cb` |
| Key length 27 | `0x477aee7` | `0x526d690` |
| Overlapping 16-byte comparisons | `0x477aef3`, `0x477af00` | `0x526d69c`, `0x526d6a9` |
| Missing and duplicate field formats | `0x477b7be`, `0x477babf` | `0x526d8e4`, `0x526d95a` |

The two vector comparisons select bytes 0–15 and 11–26 of
`bucket_limit_mult_threshold`. Both length diagnostics say
`struct AlertConfig with 1 element`. The library uses a Serde struct
with one unsigned 64-bit field. The integer participates in the
saturating multiplication at `0x59db5fb`. The independent floating
alert uses a different comparison at `0x59db525`. A test crosses
the guard's initial bucket and checks both strict thresholds.

## When does an edit take effect?

Both callers use [modified_time](../RE-001-node115-foundation-modified-time/README.md)
at `0x15027d0`. It checks the nanosecond bound, subtracts the epoch
and rejects seconds with a nonzero upper word at `0x150284b`. It
stores zero fractional seconds at `0x1502881`. Two writes within
the same second therefore share a stamp. The previous compile-only
store kept fractions. The new implementation uses the shared helper.

On a successful reload the target replaces the value and timestamp,
drops the old error, clears its word at `0x57d3447` and checks
`0x64f01d8`. The slow path loads `0x64f01c0` at `0x57d3469` and
calls the once implementation at `0x57d349e`. The former resolves to
`0x1568de0`, the existing argument summary initializer. The returned
text is discarded. Metadata failure and decode failure leave this
success path unvisited. The five-second check and retry rules from
the earlier tracker still apply.

## Creation and side effects

For a missing regular file the IP constructor selects 100. Its default
writer at `0x4773b90` produces a pretty JSON object using two spaces.
The preflight at `0x4773dcc` calls `0x15020f0` before the staged
writer at `0x15024a0`. It obtains a [generated name](../RE-012-generated-name-115/README.md)
and passes `fu_write_string_to_file_tmp/{name}` to the
[temporary path factory](../RE-012-temp-path-factory-115/README.md).
The candidate starts under `{home}/tmp/`. On failure to prepare the
parent, the factory prepends `/tmp/` to the **whole** candidate. If
both preparations fail it returns the first candidate.

The write to the selected temporary file at `0x150255d` precedes a
second destination parent check. At `0x150264b` the target enters
`0x1502da0`, checks source metadata and constructs a move operation
with the literal `mv` at `0x465a0c`. The node dispatches a shell job
through `0x1535fd0`. This implementation invokes the local `mv` utility
with literal argument boundaries and checks its exit status. It omits
shell expansion, the shell job's output file, and its error decoration.
These differences, the unresolved global initialization and the
external diagnostic sink remain integration gaps. The tests only
write under private synthetic roots and exercise primary staging.
The fallback path was verified statically.

## Comparisons

[Replay](routes.py) verifies the pinned ELF, the original 26 calls and
34 further calls. It checks the [retained bytes](records.json) against
the actual [release objects](rebuilt.hex) built with ThinLTO, overflow
checks, unwind, jemalloc and the locked dependencies. Each successful
comparison spans a whole FDE and a complete function symbol at offset
zero. The only masks are the four-byte PC32, PLT32 and GOTPCREL fields,
all with addend −4. Direct references are followed by full symbol
identity before display normalization. GOT and PLT slots, the two error
formats and all 40 operand destinations are checked separately.

* Eight functions reproduce 701/701 bytes outside fields and 713/861
  bytes raw. No complete function in that group is raw equal. The
  115-byte read failure and 198-byte JSON failure at `0x50dd4f0` and
  `0x50dd610` add 313 first-party transport bytes. Three additional
  dependency windows contribute 181 bytes. The other three already
  have entries. The existing 273-byte time helper is checked separately.
* A borrowed path selected a 19-byte formatter. The owned path
  reproduces the 20-byte string formatter at `0x4fcd700`, shared by
  both error closures. An initial read error at `0x4773a90` and a
  staged-write error at `0x15026e0` differ outside fields. The
  reconstruction emits a value load where these two targets take
  the address of the I/O error. Both negative results are preserved.
* The file-backed read, write, JSON parents, existence and directory
  checks, and entry shims still differ in extent. The earlier generic
  probe now produces a 421-byte refresh against 598 bytes. Its
  [previous 344-byte result](../RE-012-node115-rate-config/rebuilt.hex)
  and [current body](../RE-012-node115-rate-config/argument-cache.hex)
  remain separate. Its six qualified helper bodies are unchanged.
  No milestone or equivalence claim follows from these windows.

## Reproduce

GNU objdump 2.47 was used with `-d -Mintel --no-show-raw-insn` over
the selected FDEs. The scripts use Python 3.14 and Rust 1.95.0
(LLVM 22.1.2). The comparison binaries are compiled only.

```bash
p=research/work-items/RE-012-node115-ip-config-file
old=research/work-items/RE-012-node115-rate-config
for out in work/transport115/a work/transport115/admit-b; do
  CARGO_TARGET_DIR="$out" RUSTFLAGS=-Csave-temps cargo +1.95.0 build \
    --offline --locked --release --manifest-path "$p/Cargo.toml"
  python3 -B "$p/routes.py" "$out"
  CARGO_TARGET_DIR="$out" RUSTFLAGS=-Csave-temps cargo +1.95.0 build \
    --offline --locked --release --manifest-path "$old/Cargo.toml" --bin rate-config
  python3 -B "$old/replay.py" "$out"
done
for opts in '' '--all-features' '--release --all-features'; do
  cargo +1.95.0 test --manifest-path src/net-utils/Cargo.toml --offline --locked $opts
done
(cd "$p" && sha256sum -c --quiet MANIFEST.sha256)
```

## Evidence

- Change types: non-ui
- Test results: [Offline excerpts](validation.txt) include 44 default transport tests and 104 all-feature tests each in debug and release. An initial test used a timestamp before the starting bucket and missed the reset. The corrected test checks both sides of that transition. The [earlier repository-wide run](../RE-012-node115-admission-diagnostics/validation.txt) failed in 79 of 1,793 files and predates this change.
- Proof of change: Two release builds agree on the comparison records and reject 701 single-byte instruction mutations and 40 redirected operands. Six file tests exercise creation, stamp boundaries, error retention, strict JSON decoding, a symlink reload through rate accounting and parent-creation failure.
- Runtime logs: [Synthetic file tests and static replays](validation.txt) use no captured execution, credentials, public network or chain activity.
