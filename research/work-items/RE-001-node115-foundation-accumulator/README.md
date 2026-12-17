# RE-001 Hourly accumulator and lazy map entry

Linux x86-64 node #115 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. This follows the [248-byte map entry](../RE-001-node115-foundation-map-wide/README.md) through its constructor and update into the hourly writer. The [implementation](../../../src/node115-base/src/accumulator.rs) and [filesystem test](../../../src/node115-base/tests/accumulator.rs) are independent Rust, MIT. No target code executes.

## From metric to stream

At `0x57e7100` the caller formats `consensus/{kind}` before the lookup even on a hit. The [metric formatter](metric.rs) reproduces all nine jump destinations, strings and Formatter::pad references at `0x582ad40`. Arm four uses `RpcRequestsRegistered`. A trial with the same-length words in the other order passed the code comparison but failed literal binding at `0x93660c`. The 173-byte [caller](agg-driver.rs) qualifies as supporting evidence only. It belongs to consensus.

The call at `0x57e715b` passes the entry and the borrowed String to `0x4da4020`. The occupied branches return an existing 240-byte value. A vacancy calls through `0x64e0f90` with the string slice, then inserts into a tree or ring. Both bounds failures use `base/src/l1_map/entry.rs:64:17`. Caller coordinates in the reconstruction differ. The new type also reproduces the full lookup at `0x4dc29d0` and all five distinct collection helpers from the earlier structural probe.

The constructor at `0x1545d20` copies the original name and formats `accumulator_buckets/{name}`. It calls the [daily constructor and hourly switch](../RE-001-node115-foundation-daily-liner/README.md) in that order. The 176-byte daily writer begins at +24, followed by the zero count and signed delta at +200 and +208. The interval at +216 is 30.0 seconds and the timestamp at +224 is absent. Declaring the totals before the stream in Rust gives the observed zeroing before the writer copy. The earlier C layout produced a 394-byte body with different instruction ordering.

## Update and release

At `0x1545900` the UTC read precedes signed saturating addition and unsigned saturating increment. Both counters are stored before the [time check](../RE-001-node115-foundation-cadence/README.md). The first record passes. Thereafter the prior time plus the interval must be strictly earlier than the observation. A failed addition uses the maximum date and time. Retrograde and equal-deadline samples still contribute. The path at `0x1545b04` publishes the timestamp, rotates if needed, attempts the write and zeros both counters at `0x1545cc0`. There is no final emission of pending totals on release.

The encoder at `0x1545eb0` emits the three keys `time`, `n`, `delta` in order. The string path at `0x1598e80` reaches `0x15608d0`, which writes a T between calendar date and time. The numeric paths reach unsigned and signed decimal writers at `0x1599300` and `0x1599120`. The surrounding `0x14c3670` reserves 128 bytes and appends a newline on success. The implementation uses Chrono Debug and decimal formatting for this fixed record. The generic encoder, error allocation and full 1,041-byte update remain uncredited.

At `0x57e1f80` the optional stream at +72 is flushed and released before the directory at +0 and registration at +24. The same order appears on unwind. [DailyLiner](../../../src/node115-base/src/daily_liner.rs) now declares the stream first to preserve registration during the flush. The layout test checks the complete size and seven offsets. Before this change the 127-byte release freed the name first. The updated build gives 450 bytes versus 360 at `0x57e1f80`, `0x4c321d0` and `0x51c3960`. Error cleanup is inlined differently. These three remain open.

## Replay limits

[Compiler bytes](rebuilt.hex) and [records](records.json) retain full FDE comparisons, compiler relocation masks, caller instruction slices and operand destinations. Two new Foundation functions account for 796 bytes. Seven library functions add 4,597 bytes, including recursive tree insertion. Seven prior bodies and the separate caller receive no additional credit. The verifier checks 185 displacements across all 17 functions, including the nine-way dispatch and both map representations. Library panic locations are checked against the sysroot. Deeper callbacks, remaining data and component identity stay open.

The probe uses the production accumulator and cadence files. [Adapters](agg-lib.rs) expose the constructor and record call across crate boundaries. [Stream wrappers](streams.rs) supply a fixed home and draw only for compilation. These wrappers model call signatures and receive no credit. The one-unit build reproduces the lazy entry and caller. The 16-unit build reproduces the constructor and both insertion helpers. This does not establish a simultaneous linked-image match.

## Reproduce

Use Rust 1.95.0 Linux x86-64, Capstone 5.0.7 and the locked offline helper dependencies. Upstream licenses remain in effect.

```sh
p=research/work-items/RE-001-node115-foundation-map-helpers
ac=research/work-items/RE-001-node115-foundation-accumulator
for i in c d; do
    export CARGO_TARGET_DIR="$PWD/work/foundation-wave20-integrated/helpers-$i"
    cargo +1.95.0 rustc -j4 --bin map-probe --manifest-path "$p/Cargo.toml" \
        --release --offline --locked -- --emit=obj,link -C save-temps
    out="work/foundation-wave20-integrated/ordered-$i"
    bash "$ac/build.sh" "$CARGO_TARGET_DIR/release/deps" "$out"
    python3 -B "$ac/verify.py" "$out"
done
cargo +1.95.0 test --manifest-path src/node115-base/Cargo.toml --offline --locked
```

The [offline log](validation.txt) includes the two replays, context, opcode and redirect controls and reconstructed test results.
