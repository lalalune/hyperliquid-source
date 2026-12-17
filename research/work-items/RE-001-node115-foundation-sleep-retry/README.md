# RE-001 | Shell wait retry

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base revision `043140db1f03cf49f10d462436a5f385ad28abb3` plus local work.
Static ELF analysis and offline Rust tests only.

## Schedule and lifetime

The [policy](../../../src/node115-base/src/sleep_retry.rs) at
`0x1561970..0x1561ba2` calls through slot `0x64e0a20` before testing
the slice pointer. Both calls supply the same object and the location
`base/src/shell.rs` line 55 column 32. Zero returns success. On failure,
a null slice address selects three doubles at `0x467738`, 0.001, 0.05
and 1 second. A non-null empty slice goes directly to the error path.
Each element passes through `0x15ed960` before the standard library sleep.
The inlined loop skips zero and retries clock_nanosleep on error 4.

The new error stays in R12 across the previous error's destruction at
`0x1561ab1`. Success after a failure drops that retained error too.
Exhaustion formats the operation, the selected slice and the last
error using Display, Debug and Display respectively. The template is
at `0x44b859`. Using a direct formatting bail macro gave 538 bytes.
Formatting a String and passing it to Error::msg reproduced 562.

All four observed direct calls pass `shell::wait_retry` and a byte of
two at object offset 24. The call at `0x154a9a3` clears ECX. Calls at
`0x1535d8f`, `0x15a18e2` and `0x5a368fe` pass three doubles with values
1, 3 and 10. The verifier checks each setup from its containing FDE.
Indirect callers are outside this count.

## Evidence and limits

The [two builds](validation.txt) give 488 raw equal bytes and 486
equal bytes outside 19 four-byte ELF relocation fields. [Verification](verify.py)
binds the destinations, data, imports and both locations. A separate
53-byte assert helper is dependency code. Six previously matched
bodies totaling 1,182 bytes are rechecked without new credit.
The [records](records.json) retain two gaps. The inert wait boundary
in [lib.rs](lib.rs) gives 30 bytes versus 1,614 and only models the call.
The current Error::msg gives 100 versus 110. The separate
[time-errors](../RE-001-node115-foundation-time-errors) comparison
reproduces all 110. No shell command, captured node or visor was run.
The public closure interface is an inference for the unit result case.

The integrated build initially failed to import held-lock helpers.
The corresponding #115 files already present in the checkout match
local revision `3dd891ad2`. The crate now exposes those helpers and the
previously disconnected quota, file-age, calendar and recurrence modules.
Using generic types for the tracked lock records broke the existing
lock-order comparison. The registry diagnostic records are now separate,
preserving the tracked layouts and both earlier comparison builds.
These connections receive no new byte credit.

Two earlier comparison packets were replayed with the integrated crate.
The [bucket](../RE-001-node115-foundation-bucket-run) symbol suffixes
changed. The [accumulator](../RE-001-node115-foundation-accumulator)
also has a different unqualified DailyLiner destructor, 330 bytes versus
360 after changes to writer inlining. The previous 450-byte negative
had SHA-256 `4c174df02ed3cf5f6f9b2a68ebaadc7ed827df68a7acc136f8120c1f8780e77a`.
Both pairs reproduced their original registered body bytes exactly.

## Replay

Use the [map helper](../RE-001-node115-foundation-map-helpers) offline
release dependencies in separate directories built with the pinned toolchain.
From the repository root run

```bash
p=research/work-items/RE-001-node115-foundation-sleep-retry
w=work/foundation-wave20-integrated
for i in c d; do
    bash "$p/build.sh" "$w/wm-$i" "$w/helpers-$i/release/deps"
    python3 -B "$p/verify.py" "$w/wm-$i"
done
cargo +1.95.0 test --offline --locked --manifest-path src/node115-base/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path src/node115-base/Cargo.toml --features tokio-supervision
```
