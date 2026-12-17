# RE-012 | How does the rate limit file reload report a failed read?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `transport`, task RE-012, issue #3906. This continues the
[rate configuration packet](../RE-012-node115-rate-config/README.md), which
left the reload at `0x57d32a0` at 421 of 598 bytes.

The reload is now complete: **598/598 raw-equal bytes**. Before linking, 534
bytes already agree. All 20 operands are predicted from outside the reload.

## Observations

- `0x57d32f6` reads the tag of the timestamp result. `0x57d3459` and
  `0x57d34d7` test it again, so the result lives to the end of the function.
- Both file calls receive one copy of the path, read at `0x57d32dd`.
- On a failed read, `0x57d3370..0x57d3381` write one absent pointer and six
  zero bytes. The message is built after that and goes to `0x150b310`.
- The message passes through the limited Display at `0x582a220`.

## Inferences

[`TrackedMultiplier::reload_if_changed`](../../../src/net-utils/src/rate_config.rs)
binds the result first and leaves early on an error. An unchanged file falls
through to the shared `false`. `LogFields` holds the seven empty values. Their
meaning is unknown. All names are ours.

The message is now cut at 10,000 bytes, as in the node. Stores that do not use
the fields keep their behavior through the provided `report_with`.

[Source controls](src/bin) change one property each. Each is its own program,
because forms compiled together change each other.

| Form | Bytes | Differing outside relocations |
| --- | ---: | ---: |
| Same as the source | 598 | 0 |
| Error tested through a reference | 598 | 0 |
| Unchanged file returns before the read | 598 | 3 |
| One `if let` chain | 599 | |
| Error tested with `is_err` | 596 | |
| Comparison as a match guard | 569 | |
| Log fields as a literal at the call | 600 | |

The first two forms are equally good, so the spelling of the error test is open.
The last row was also tried with three other spellings of that test. The fields
had to come from a store call each time. A value that the compiler folds before
inlining gave 600 bytes.

`load` must be in another codegen unit from its caller, so the package sets 16
units. With rustc's default merging the reload is 578 bytes.

## Placement

[gate.py](gate.py) needs no compiler. It erases the reload before it reads peers.

| Operand | Prediction |
| --- | --- |
| Cadence, file time, error Display, `Once::call`, cleanup panic | The one registered body with the callee's masked bytes, then its only `.got` slot |
| `Utc::now` | The one registered body of that name. Ours is three bytes longer, so its bytes are not used |
| Message | The only copy of the literal |
| Format template, logger slot | Loaded by all eight other functions that use the message |
| Limited Display, path Display | Several equal copies exist. The message's users on both sides of the reload load the same one |
| Cache state, cell, vtable, Location | Operands of the registered getter at `0x1560a40` |
| `load` at `0x50dd140` | See below |
| `_Unwind_Resume` | Import stub |

`load` is not registered and has no other caller. The text
`bucket_limit_mult_threshold` leads to the JSON visitor at `0x4bd33e0`. Its only
caller that also uses the file loaders' JSON failure at `0x50dd610` is
`0x50dd140`. As a second check, eleven loaders use that failure and only
this one has no caller outside the reload.

## Limits

The bodies of `load` (810 bytes) and the logger are not reconstructed. The
probe's versions stand in for them. The registered callees that are
relocation-qualified keep their own open operands.

## Effect on dependents

The lock profile probe has no first-party change. In the older rate
configuration probe, the six helper matches and the reset result are the same.
Five bodies there that never had a comparable extent change size.

## Reproduce

Rust 1.95.0 (59807616e) and cached dependencies. No captured program runs.

```bash
p=research/work-items/RE-012-node115-rate-reload
for d in work/reload-a work/reload-b; do
  CARGO_TARGET_DIR="$d" RUSTFLAGS=-Csave-temps cargo +1.95.0 build \
    --manifest-path "$p/Cargo.toml" --offline --locked --release --bins
  python3 -B "$p/rebuild.py" "$d"
done
python3 -B "$p/gate.py"
python3 -B -m unittest discover -s tests -p test_node115_rate_reload.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

- Change types: non-ui
- Test results: [Validation](validation.txt) records two builds, the controls and the source tests. `transport_integration` is excluded because it does not compile on main since e122cba20.
- Proof of change: [Records](records.json) hold the relocations, predictions and control sizes for the [unlinked](unlinked-code.bin) and [linked](linked-code.bin) images.
- Runtime logs: [Offline output](validation.txt). The captured node was only read statically.

No component gate changes. New code is MIT.
