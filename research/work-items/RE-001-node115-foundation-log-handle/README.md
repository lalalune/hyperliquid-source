# RE-001 · #3906 · Log handle construction

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The one new comparison covers the complete FDE at `0x15a6510..0x15a6674`.
Of 356 bytes, 290 agree directly. All 288 outside 17 four-byte x86-64
PC32, PLT32 and GOTPCREL fields agree. The 48-byte exception table agrees
without masks. The [raw compiler section](bodies.bin) and [comparison](records.json)
include the linked target hex, all differences, destinations, unwind regions
and two cleanup functions already in the registry. No progress gate changes.

The [table cleanup](table.bin) also resolves an existing 274-byte comparison,
`node115-i3929-hse2-1553530`. The old hashbrown candidate agreed at 258 of
266 unmasked bytes. The new one agrees at all 266. Both use exactly the
four-byte fields at 70 and 255. Each references `_rjem_sdallocx` through
`0x64df4a0`. The old entry is retained as `prior_candidate` and its original
bytes are rechecked against the same FDE. The 109-byte settings cleanup
and 293-byte error formatter were already relocation-qualified.

## Settings and handle

The caller at `0x1544df4` passes stack offsets 0x120 and 0x98, then copies
136 bytes back from 0x120. The constructor gets a UTC timestamp, applies
a zero offset through Chrono and passes its date word and the settings to
`0x15a3b90`. It reads the throttle flag after the builder returns. Registration
goes through slot `0x64e1488` to `0x474f6a0`, the previously matched
`log4rs::init_config`. The failure vtable at `0x63ffe60` gives size zero,
alignment one and formatter `0x15ae5b0`. This build matches its 293 bytes
outside eight operands. Its 14-byte name at `0x468c3f` is `SetLoggerError`.
The call site at `0x63ffd30` records `base/src/log/handle.rs`, line 41,
column 49. The probe's own source path and location differ.

| Output offset | Evidence |
| --- | --- |
| 0..80 | Settings copied in five 16-byte moves. |
| 80..88 | Nonzero registration result. A zero result reaches the unwrap failure. |
| 88..128 | Disabled writes a zero niche into the temporary. Enabled uses the descriptor at `0x63ffd10`, pointing to 16 bytes of 0xff, plus a zero word. |
| 128..132 | The nonzero date word passed to configuration. |

Inactive payload and trailing padding are unconstrained. The table destructor
at `0x1553530` uses an 80-byte bucket stride and releases a vector at
bucket offset 24 with capacity times 12. [driver.rs](driver.rs) uses a layout
witness for that row. The key, element semantics, hasher and meaning of the
extra scalar remain unknown. The configuration builder in the probe produces
an empty disabled configuration. Its ABI is exercised, but its body and the
node's appender selection, output paths and rotation remain open. The
existing local `runtime_utils::LogHandle` container is outside this comparison.

### Optional filenames

At `0x1544270` the named `err_fln` and `stdout_fln` fields at offsets 0 and
24 share vtable `0x63fdf08`. Its formatter `0x1552510` selects `None` at
`0x45a0c0` or `Some` at `0x459fb0` and formats the inner pointer and length
via `0x1500860`. The builder saves their capacity words at stack offsets
0x298 and 0x2a0, tests them against 1 << 63 at `0x15a4216` and `0x15a3f15`,
and separately checks for zero length on present paths. These observations
and cleanup support `Option<String>` for both fields in
[LogSettings](../../../src/node115-base/src/log_settings.rs).

[Negative evidence](rejected.json) retains the old settings build and a
separate generic registration trial. The old pair of required strings still
matches the outer code after masking, but cleanup is 74 bytes against 109.
With optional filenames all 109 bytes agree outside the three sized releases.
A generic callback copied the configuration and gave 433 bytes with 279
non-field differences in the overlap. Neither failure receives credit.

## Offline replay

From the repository root with cached dependencies, use new output directories.
Only independent Rust tests run natively. No captured binary is executed.

```bash
p=research/work-items/RE-001-node115-foundation-log-handle
for i in a b; do
    out="$PWD/work/3906-handle-$i"
    cargo +1.95.0 rustc --locked --offline --release --manifest-path "$p/Cargo.toml" --target-dir "$out" --bin logprobe -- -Csave-temps
    python3 -B "$p/verify.py" "$out/release/deps"
done
cargo +1.95.0 test --locked --offline --release --manifest-path "$p/Cargo.toml" --target-dir "$out"
python3 -B tests/test_foundation_log_handle_115.py -v
export CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true LINER_FLUSH_PERIOD=5
cargo +1.95.0 test --locked --offline --release --manifest-path src/node115-base/Cargo.toml
cargo +1.95.0 test --locked --offline --release --manifest-path src/node115-base/Cargo.toml --features tokio-supervision
```

The [interpreter](trace_log.py) follows the constructor, checked offset,
empty table release and settings release. Synthetic fixtures supply the
clock, builder, registration, sized deallocation and panic boundaries.
The ELF's LSDA selects landing pads for injected faults. All 27 combinations
of absent, present-empty and allocated filenames/directories run with both
flags across success and five failure modes. An extra 27 cases inject a second
fault at table cleanup. The zero date and double fault are branch controls,
with no claim that a valid UTC conversion or empty table normally fails.
The two native subprocesses isolate global registration. Each checks success
and a second registration failure. See [offline output](offline.log).

## Validation dependencies

The wallet-result probe directly imports the changed Rust file. Its source
pin was refreshed. The original and edited checkouts reproduced identical
564-byte sections and identical local records. The strict comparison against
the historical records rejected two anonymous LLVM suffixes in both builds.
The historical records were retained.

During this task `make verify` stopped at the report-lines manifest. It
still pinned `src/net-utils/src/primitives.rs` before `b1496c0945`. Comparing
the file before the test module with comment lines excluded gave identical
bytes, and the two channel deadline tests passed. Only the stale pin changed.
