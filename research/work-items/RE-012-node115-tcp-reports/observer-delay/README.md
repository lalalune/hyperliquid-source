# RE-012 #3911 | Does the TCP observer stop after one timer?

Transport, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 249842554c5cb6020661f3f783bd1fd110729f25. ELF VAs.

## Evidence

- Change types: non-ui
- Test results: Two builds agree. 187 raw equal and 225/225 placed bytes, one hit in 224 placements including reversed Arc slots. 225 individual byte changes and 11 shifted bindings rejected.
- Proof of change: [Results](results.json) retain the 231-byte edition 2021 control. The [one-shot drop model](../observer-drop/) did not establish recurrence. [Rust probe](loops.rs) now reproduces the complete outer poll.
- Runtime logs: [Offline comparison](offline.log). No captured execution.

## Reproduce

Prepare both locked tcp-reports trees from
[getter placement](../../RE-012-node115-registry-keys/getter-placement/README.md#reproduce).
From root, using their Tokio 1.52.3 rlibs and rustc +1.95.0 -O
--emit=obj --crate-type=lib with editions 2021 and 2024, run

```bash
p=research/work-items/RE-012-node115-tcp-reports/observer-delay
python3 -B "$p/replay.py" work/g3911a work/g3911b >"$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Observation and scope

The [initializer](../observer-box/) writes 1.0 and 30.0 at stack +48
with tag zero 160 bytes later. Table 0x64014a8 dispatches to
0x15d6e00. Fresh entry copies the f64 to +8 and clears +152.
Resume tag 3 bypasses both writes. At 0x15d6e4c the caller passes
self+8 and the original context to 0x15d5cb0. Pending saves 3 at
+160. Ready runs conditional child cleanup then repeats with the
original f64. Unwind calls the [registered delay destructor](../../RE-002-node115-tokio-delay-drops-link/)
at 0x15df2a0 and poisons +160 with 2. This identifies an indefinitely
repeating delay. No report emission is visible in this outer loop.

Propose first-party shared LU poll [0x15d6e00,0x15d6ee1), offset
zero in [placed.hex](placed.hex), edition 2024, no masks. Only compiler
relocations were placed. Location binding uses the observed base/src/lu.rs
220:26 descriptor. Timer operations are opaque ABI boundaries. Companion
is a second consumer to retain the shared call, with only its 600.0
argument modeled. No companion, LSDA, executor or full gate claim.
Next compare the 955-byte delay including its zero bypass and cold paths.
