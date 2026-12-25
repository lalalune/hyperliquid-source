# RE-009 / #3910 — Clock failures during staging-name creation

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static artifact reads and local fixture tests only. No captured program ran.

## Behavior correction

[The Storage default](../../../src/node115-db/src/db_home/publish.rs)
previously sampled the clock first, discarded subsecond precision on
pre-epoch errors and derived a replacement word from the nanoseconds.
A reading one nanosecond before the epoch therefore produced a
1970-01-01 name. A date beyond the last packed year also produced a
name. Both readings must fail before formatting.

The default `current_name()` now draws its replacement word first and
passes the clock reading through the same range checks as the native
success path. The private `read_name` takes two callbacks so order and
failure edges can be tested without altering the host clock. The public
`generated_name` remains a pure formatter for an explicitly supplied
signed timestamp, including 1969. This distinction preserves the
existing formatter use case. The [application](../RE-009-i3910-staging-word/)
now uses the thread generator. The isolated build still uses a hasher
key. Generator state, entropy and sequence are outside this result. No TLS value or runtime state is assigned.

## Static evidence

[check.py](check.py) rechecks 16 complete functions, their CIE and
FDE records and the anchors of [the name generator](../RE-012-generated-name-115/)
and [the clock](../RE-012-time-producer-115/). It follows both calls
from the EVM restore through the marker at `0x1505a50` and the height
writer at `0x422f320` into the shared staging writer `0x15024a0`.
The latter calls through slot `0x64e0978` to `0x1501360`.
At `0x15013fa` the generator loads one u32 and advances the index.
The clock call at `0x1501415` uses `0x64e0990` to reach `0x1629690`.
The formatted buffer call follows at `0x1501453`.

The clock subtracts the epoch at `0x16296cb` and branches on a failed
duration at `0x16296dd` to the 29-byte pre-epoch diagnostic and error
helper. The packed-calendar check at `0x1629738` has a separate failure
call. Its constructor `0x1628f50` accepts years −262143 through 262142.
The unsigned branch at `0x162904b` checks the shifted year against
`0xfff80002`. Counting Gregorian days through 262142 gives 95,026,237
days after 1969, so the first invalid second is 8,210,266,876,800.
[static.log](static.log) lists the direct and loader-resolved calls.
The tests check failure boundaries. They make no claim about native
panic payload layout, OS failure handling, or normal execution of
either restore path.

## Reproduction

From the repository root with Python 3, pyelftools and Rust 1.95.0
on Linux x86-64, run the following steps after applying the source
change. The control script builds temporary copies and keeps the
checkout read-only.

```sh
p=research/work-items/RE-009-i3910-clock37
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum -c "$p/INPUTS.sha256"
python3 -B "$p/check.py"
export CARGO_TARGET_DIR="$(mktemp -d)" CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0
cargo +1.95.0 test --lib --locked --offline -j1 --manifest-path src/node115-db/Cargo.toml name_tests
cargo +1.95.0 test --test file_publication --locked --offline -j1 --manifest-path src/node115-db/Cargo.toml generated_names_follow_the_native_display_shape
python3 -B "$p/controls.py"
```

[tests.log](tests.log) is from a private one-core Linux build with
source prefixes shortened. Four new tests and the existing formatter
test pass. Reversing the read order, clamping a negative duration or
moving the upper bound by one second each causes its specific test to
fail. The previous source hash was
`afdda10b1f18bce34e67fe48d415828c7f70dc04257d7cb94f6c47a89a2ea588`.
Two unrelated existing formatting differences remain. The patch
commutes with rustfmt and introduces no additional differences.
No code or data interval or milestone is added.
