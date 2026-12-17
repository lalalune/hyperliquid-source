# RE-001 | Named worker handoff

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3` with integrated changes.
Static analysis and local Rust tests only.

## Handoff and cleanup

The [scheduled launchers](../RE-001-node115-foundation-scheduled/README.md)
pass a borrowed name, flag and boxed task into the FDE
`0x15d6730..0x15d6df5`. Allocation of the one-shot channel and capture
precedes the flag test at `0x15d6870`. The capture owns the name.
The [report callback](../RE-001-node115-foundation-supervision/README.md)
is erased when the branch hands the task to the monitor. A failure during
span creation still has a concrete box to release at `0x15d8e50`.
Both erased cleanup paths pass the table at `0x64013f0` to `0x15db990`.
The [shared macro](../../../src/node115-base/src/supervision.rs) lets
[handoff](../../../src/node115-base/src/worker.rs) keep the concrete
type until that point.

The plain and instrumented spawn calls reach `0x15c94a0` and `0x15ca2d0`.
The [worker evidence](../RE-001-node115-foundation-worker/README.md)
traces each to its own monitor poll. Both paths start the watcher
at `0x15d60b0`. The callsite at `0x64f03e0` starts with interest 255.
The metadata at `0x6401378` identifies an INFO span named
`tokio_spawn_forever`, target `base::lu`, with one field
`discriminant` containing the borrowed name. Module, file and line
differ in the reconstruction. The [verifier](verify.py) checks each
version separately, including the backlink, field and method tables.

## Comparison limits

Two [offline builds](validation.txt) reproduce 1,481 of 1,481 bytes
outside the 63 four-byte relocation fields of the 1,733-byte handoff.
1,504 bytes agree raw. Three span cleanup bodies add 307 dependency bytes.
The 62-byte typed drop is already counted elsewhere. [Records](records.json)
include target bytes, all operand bindings, the raw scores and eight
excluded helper mismatches for this build. [Source bytes](rebuilt.hex)
are indexed by source_offset. The check mutates each body, displacement,
key table slot and metadata field. No runtime or component identity claim.

The [driver](driver.rs) keeps an independent possible unwind across an
erased reporter live. Without that use the compiler specialized the
destructor and omitted two table loads. This is a comparison root only.
The [dependency profile](Cargo.toml) uses tracing's log feature with
release logging disabled, reproducing metadata retention in disabled
spans. The original feature graph is unknown. The ordinary library
configuration remains unchanged. Its [separate comparison](../RE-001-node115-foundation-worker/records.json)
still differs. Independent code is MIT. Crates retain upstream licenses.

## Replay

First build the two sets of worker dependencies following the
[worker replay](../RE-001-node115-foundation-worker/README.md#replay).
Keep the working directory at the repository root.

```sh
p=research/work-items/RE-001-node115-foundation-handoff
for i in a b; do
    w=work/worker-$i
    CARGO_TARGET_DIR="$PWD/$w/log" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=4 \
        cargo +1.95.0 build --manifest-path "$p/Cargo.toml" --offline --locked --release -j2
    bash "$p/build.sh" "$w/handoff" "$w/alloc/release/deps" "$w/tokio/release/deps" \
        "$w/wake/release/deps" "$w/log/release/deps"
    python3 -B "$p/verify.py" "$w/handoff"
done
cargo +1.95.0 test --offline --locked --manifest-path src/node115-base/Cargo.toml --features tokio-supervision -j2
```

## Integration with the supervision launcher

The production and supervision builds at `1075379de9` use edition 2021.
The worker and handoff remain edition 2024. The optional
`tokio-supervision` feature exposes both the worker and supervision
modules in `node115-base`. Production remains available by default.
The [integration replay](integration.log) retains the old and new LLVM
suffix for one excluded destructor at 0x15dacd0. Both fresh builds
agreed on the new suffix. All compiler bytes, target bytes, bindings,
negative comparisons and other symbol names were unchanged.

The [cross-packet tests](../../../tests/test_foundation_worker_paths_115.py)
trace both monitor paths from the handoff. They check the six launcher
and monitor bodies with 224 observed PC-relative destinations and one
thread-local displacement from `init_current`. They also verify the two
panic-counter operands in each of three thread cleanups. The placement
checks add no raw-byte credit. The three launchers at 0x1534ed0,
0x15d60b0 and 0x15d63c0 were already present on the integration base.
