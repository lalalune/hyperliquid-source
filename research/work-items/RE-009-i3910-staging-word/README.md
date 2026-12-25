# RE-009 #3910 · Word and clock sources for staged publications

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All reads of the captured executable were static. The tests run independently
built Rust on synthetic inputs.

## Which generator is used

The [two publication routes](../RE-009-i3910-clock37/) reach
`0x15024cf`, whose indirect call selects `0x1501360`. In that function
a ready thread handle and its lazy initializer share the same TLS base.
The draw consumes a 32-bit element at `0x15013fa` and advances the stored
index before the clock call at `0x1501415`. See the [912-byte independent
placement](../RE-009-i3910-numeric37/), the [initializer and location
strings](../RE-001-node115-thread-rng-init-emulation/) and the [earlier
Rust comparison](../RE-001-node115-foundation-registration-retry/). The
last two support an implementation with the vendored rand 0.8.5.
Version identity across the entire node remains unresolved.

The [application](../../../src/hl-node/Cargo.toml) enables `staging-rng` on
the [database](../../../src/node115-db/Cargo.toml). The [default name
callback](../../../src/node115-db/src/db_home/publish.rs) holds the thread
handle over the clock read and formatting. The existing isolated mode
keeps a substitute word so the small offline graphs can build without
a generator. Both modes use the same checked clock and the same formatter.
The state of that thread, the entropy provider, the exact generated
sequence and exception-path equivalence remain open. This evidence adds
no new code or data interval.

[trace.py](trace.py) follows calls on the paths to normal returns in the
debug publication test. It resolves direct branches and relative loader
slots, including the two distinct `FnOnce` adapters. It treats Rust's
null and misalignment panic handlers as diverging. A loop, unresolved
call, unknown jump or distinct returning call sequences fail the check.
The two [fresh](trace.log) and [integrated](integrated38.log) builds
both reach `BlockRng::next_u32` before `SystemTime::now`, then compute
the duration, check the result, format and drop the handle. The
[isolated build](negative38.log) fails at the missing handle calls.
These checks follow a debug link and do not establish identical
optimized machine code. The [four clock mutations](clock.log) were
rejected again after connecting the generator.

## Replay

Use Python 3.12, pyelftools 0.33, Capstone 5.0.7, Git, GNU nm and
Rust 1.95.0 on Linux x86-64. Use a new target directory for a single
unambiguous test executable.

```sh
set -eu
p=research/work-items/RE-009-i3910-staging-word
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum -c "$p/SOURCES.sha256"
python3 -BO "$p/check.py" | cmp - "$p/static.log"
python3 -BO research/work-items/RE-009-i3910-clock37/check.py
bash research/work-items/RE-009-i3910-numeric37/replay.sh
export RUSTUP_TOOLCHAIN=1.95.0 CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true CARGO_INCREMENTAL=0
export CARGO_TARGET_DIR="$(mktemp -d)" CARGO_PROFILE_TEST_DEBUG=0
cargo test --locked --offline --manifest-path src/node115-db/Cargo.toml \
    --features shared-arguments,staging-rng -- --test-threads=1
bin=$(find "$CARGO_TARGET_DIR/debug/deps" -maxdepth 1 -type f -executable -name 'file_publication-*')
python3 -BO "$p/trace.py" "$bin"
python3 -B research/work-items/RE-009-i3910-clock37/controls.py
```

[db38.log](db38.log) preserves the first isolated and integrated runs
(198 and 201 checks) and the 57 release checks on the DB inputs. This
first application manifest predated the incoming global allocator. The
[full application run](../RE-009-i3910-native-join/linux-38b.log) uses
the [current inputs](SOURCES.sha256) including that allocator. The two
revisions agree on all three changed DB files.

## Preserving the earlier measurements

The clock and process-lock replays stopped at `publish.rs pin` and
`source hash publish.rs`. The prior clock-only hash is
`4460af27f031bd98764dc4d58f8129f4ac7548da4d4bfbbef437fd2aa7d4a639`.
[SOURCES.sha256](SOURCES.sha256) and [BEFORE.sha256](BEFORE.sha256) pin the
combined and earlier versions. The [reverse patch](publication.patch)
can only be used for the three known DB files with exact postimages.
[staging_source.py](staging_source.py) checks each preimage and performs
any file changes on private copies. [check.py](check.py) exercises altered
inputs and a symlink. The historical [ordinary](ordinary.log) and
[force](force.log) projections verified all 552 and 529 input hashes.

The publication, capture-tag, move-failure and quoted-argument manifests
pin the current versions of two shared files, with five references across
the four comparisons. The original compiler
records and failure transcripts are preserved. The [process-lock
replay](../RE-009-i3910-process-lock/) also checks the older classifier
inputs in separate temporary directories.
