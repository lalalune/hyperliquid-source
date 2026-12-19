# RE-012 | Which IP limit survives a failed reload?

Component `transport`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `043140db1f03cf49f10d462436a5f385ad28abb3`. The independent
[tracker](../../../src/net-utils/src/rate_config.rs) implements the
[source interface](../../../src/net-utils/src/rate_limiter.rs) from the
[rate resets](../RE-012-node115-rate-buckets/README.md). The UTC cadence
helper is shared with [IP admission](../RE-012-node115-ip-admission/README.md).
See [tests](../../../src/net-utils/tests/rate_config.rs) and
[offline logs](validation.txt). Only static reads of the captured ELF
were performed. No configuration or peer was contacted.

## Observations

[records.json](records.json) retains selected machine bytes, exact FDE
bounds, literals, 14 direct calls, 12 indirect calls and the comparison
records. Coordinates are ELF virtual addresses. The replay verifies the
artifact digest first. Scope is limited to these paths.

The builder passes a reference to the 28 bytes
`ip_rate_limiter_alert_config` at 0x7e1c6a via 0x6497658 and the format
record at 0x43ec01. The suffix is `/file_mod_time_tracker/`, the label and
`.json`. The prefix depends on the environment. At 0x4784335 the byte
following the constructed string is set to one before 0x4784354 calls
0x477dea0. The 0x50-byte result is copied into the owner at +0x28.

| Tracker offset | Evidence | Interpretation |
| --- | --- | --- |
| +0 | 0x477df6d and 0x57d32dd | owned path |
| +0x18 | 0x477df8c, 0x477e0e9, 0x477e112 | unsigned multiplier, default 100 |
| +0x20 | 0x477df94, 0x477e0c0, 0x477e116 | 5.0 seconds with no previous check |
| +0x38 | 0x477e0f1, 0x57d3406, 0x57d3447 | optional last load error |
| +0x40 | 0x477df7d, 0x477e0e1, 0x57d3428 | packed last successful modification time |

The regular-file check at 0x1500d20 uses a second metadata read and
compares the mode masked with 0xf000 against 0x8000. On false and with
creation enabled, 0x477df30 passes 100 by reference to 0x4773b90. Its
error arm reaches the unwrap failure at 0x477df5a. The three-byte
extension tests compare to `rmp`. The other write arm sets a two-space
indentation slice at 0x4773d77 and calls 0x4783f20. That function emits
0x7b, names the 27-byte field `bucket_limit_mult_threshold`, emits a
newline for the nonempty object and closes with 0x7d. The write path
calls through slots 0x64e0028 and 0x64e09e8. The tracker retains 100 and
date word 0xf6401a with zero seconds and nanoseconds. This is the packed
Unix epoch. The byte enabling creation is specific to the observed caller.

For a regular file, the initial timestamp call at 0x477dfcb precedes the
load at 0x477dffa. Either failure leads to the same fallback at 0x477e038,
a diagnostic at `base/src/file_mod_time_tracker.rs` line 119 column 17,
the default value, epoch and a retained error. The success path stores
the loaded value, sampled timestamp and no error. The initial and later
load routines, 0x47735e0 and 0x50dd140, test the same extension. Their
text arms call the same reader through 0x64e09c0.

At 0x59dbbb4 the IP reset invokes 0x57d32a0. It calls 0x1629690 and
0x154ce40, the same strictly-later-than cadence predicate used by the
permit registry. The sample is committed before metadata lookup. Failure
at 0x57d32f0 drops the temporary error through its table and returns
false. It leaves both the previous error and multiplier in place. The
timestamp comparison orders signed date, then unsigned seconds and
nanoseconds. Only a strict increase reaches 0x57d335e. A failed load
reports the path and error and replaces the stored error. The timestamp
remains eligible for another attempt. Success writes both value and
timestamp, drops and clears the old error and returns true.

On each nonexempt charge with a source, 0x59db573 tests owner +0x60.
A nonzero word triggers the diagnostic at
`base/src/file_mod_time_tracker.rs` line 62 column 13. Both branches
reach the product using owner +0x40 at 0x59db5fb. The retained error
therefore does not suppress use of the last good multiplier. The two
formatter routes 0x1457050 and 0x4e395b0 jump to the same anyhow Display
implementation at 0x1456ae0, with one and two pointer loads respectively.
A test against the earlier Debug rendering detected unwanted quotation
marks. The corrected code uses Display in all three messages.

## Implementation and comparisons

The library takes a store supplied by the embedding code. It has no
implicit filesystem access. The comparison binary specializes the real
tracker for a stateless JSON store with anyhow errors. Its independently
chosen storage adapter is compiled only. The output sink has a vector and
152 unresolved bytes. It records the first-excess pair only in the probe
type. Its internals and the external logger are unresolved. In particular,
the probe does not model the global initialization guard, the full limited
formatter, the alternate rmp codec, path expansion or the write protocol.
The Rust type names and packed field roles are inferred. The synthetic
tests use an in-memory backend.

| FDE | Target bytes | Rebuilt bytes | Raw equal |
| --- | ---: | ---: | ---: |
| 0x4ef76e0 usage entry | 449 | 449 | 441 |
| 0x4ef7fb0 limit insert | 647 | 647 | 635 |
| 0x4ef8bb0 set insert | 611 | 611 | 599 |
| 0x4e395b0 borrowed error Display | 11 | 11 | 7 |
| 0x57b97a0 path Display | 20 | 20 | 17 |
| 0x1457050 error Display | 8 | 8 | 4 |
| 0x57d32a0 reload | 598 | 344 | — |
| 0x59db990 IP reset with concrete store | 653 | 653 | 590 |
| 0x50dd140 load | 810 | 198 | — |
| 0x4773b90 initial write | 862 | 711 | — |
| 0x15027d0 timestamp | 273 | 110 | — |
| 0x1500d20 regular file | 291 | 91 | — |
| 0x4efdc20 usage rehash | 1,341 | 1,707 | — |
| 0x4efc300 limit rehash | 1,296 | 1,666 | — |
| 0x4ef9b70 set rehash | 1,306 | 1,677 | — |

The six aligned helpers are dependency code. Together they reproduce
1,703/1,746 raw bytes and 1,702/1,702 outside 11 four-byte PC32, PLT32
or GOTPCREL object fields. None matches raw. The replay follows the
actual entry and insert edges from the consumer and the formatter edges
from the consumer and refresh. It checks the shuffle constant at 0x450790,
including the trailing immediate in both PC32 operands with addend -5.
All six changed opcodes fail byte comparison. Each of eleven changed
operands survives masking but fails the separate binding check.

The full-store reset has 32 differing bytes outside relocations. In both
iterator setups the compiler moved the 16-bit control-mask store ahead
of the three pointer-sized stores. This preserves the earlier isolated
reset result as a separate measurement. The 829-byte consumer fuses
the guard with charging, while the 852-byte target starts after the
guard. The 381-byte constructor root includes a compiler reification
shim, while 0x477dea0 spans 1,016 bytes. Neither pairing supplies
comparable function boundaries. Both are recorded with the other
negative results. No existing window is replaced. The registry adds
only six dependency matches and three previously absent extent failures.
No new aligned first-party bytes or progress gate are claimed.

## Reproduce

At the checkout root on Linux x86-64 use Rust and Cargo 1.95.0
(rustc 59807616e, LLVM 22.1.2), GNU binutils 2.47 and Python 3.14.10.
ThinLTO, release overflow checks and unwind are enabled. The pinned local
dependencies and cached packages in Cargo.lock are required. Both builds
reproduce [rebuilt.hex](rebuilt.hex) and the records. No probe entry point
is executed. Only the independently built tests run, with synthetic inputs
and local loopback for TCP.

```sh
p=research/work-items/RE-012-node115-rate-config
export RUSTDOC="$(rustup which --toolchain 1.95.0 rustdoc)"
for d in work/transport115/a work/transport115/admit-b; do
  CARGO_TARGET_DIR="$d" RUSTFLAGS=-Csave-temps cargo +1.95.0 build \
    --manifest-path "$p/Cargo.toml" --offline --locked --release --bin rate-config
  python3 -B "$p/replay.py" "$d"
done
export CARGO_TARGET_DIR=work/transport115/check
cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml --all-features
cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml --release --all-features
python3 -B -m unittest discover -s tests -p 'test_*rate_limit*115.py'
python3 -B -m unittest discover -s tests -p 'test_*transport*115.py'
```

The tests exercise missing and malformed inputs, failed default creation,
metadata failure, version equality, rollback, retry at one nanosecond
past the deadline, zero as a valid loaded multiplier and the first
charge after reset. The next question is how the target's diagnostic
wrapper and lazy global affect the remaining reload and charge bodies.

## Later source change

The reload check now passes its sample to the gate [by value](../RE-012-node115-utc-cadence-order/README.md).
The [replay](replay.py) prints the same report for both versions of the source.

The [complete reload](../RE-012-node115-rate-reload/README.md) now closes 0x57d32a0.
In this probe it is 545 bytes and shifts code between units. The six helpers
and the reset keep their exact results. Five other bodies that never had a
comparable extent change size, so the replay does not pin unmatched bodies for
the later source.

## Replay after later source edits (2026-12-19)

`replay.py` stopped before its comparisons after later edits to net-utils:
- `--locked` builds refused the lock, which lacked the path package
  `node115-checkpoint-clock-text` (now a dependency of
  `node115-latency-ema-projection`). `Cargo.lock` adds it.
- From 7444817c86 the charge also calls `LimitedDisplay`'s `fmt`, so the
  `Display` lookup matched two symbols. The replay now selects the charge's
  `<&T as Display>::fmt` by name.
- From e71a47c8cb the reload called anyhow's `Display::fmt` (and at ecc2f75ef0
  `String`'s) from two sites. The replay now takes the one distinct callee of
  each reload lookup.
- d2df247734 replaced the charge's two `HashMap::insert` calls with
  `contains_key` and `entry().or_insert`, so the probe called `insert` once.
  #115 calls `HashMap::insert` 0x4ef7fb0 at 0x59db54f (alerts, `+0x1d0`) and at
  0x59db624 (over-multiplier, `+0x170`), then the set insert 0x4ef8bb0 at
  0x59db64a. Both inserts overwrite, so `rate_limiter.rs` again calls
  `insert` at both crossings. The alert call's result is unused in #115
  (0x59db554 reloads the row without testing `rax`).

The replay passes on both builds with the sources of 5de5e7f0fb and this
change ([log](validation.txt)); with 5de5e7f0fb's `rate_limiter.rs` it stops
with "not enough values to unpack (expected 3, got 1)". It also passed at
b79bcc3d07 for each `rate_config.rs` revision 4bd010d16c, 7444817c86,
aa552c5e71, e71a47c8cb and ecc2f75ef0. In every run the six helpers stay
relocation-qualified (1,702/1,702 non-relocation bytes; 26 calls, 6 opcode and
11 operand mutations). Only unmatched extents change. The charge is 833 bytes
at 4bd010d16c and 877 bytes afterwards (FDE `0x59db3a0` is 852 bytes). The
reload is 545 bytes at 4bd010d16c, 623 at ecc2f75ef0 and 548 now (FDE
`0x57d32a0` is 598 bytes).
