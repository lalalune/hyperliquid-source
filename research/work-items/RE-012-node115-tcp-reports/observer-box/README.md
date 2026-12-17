# RE-012 #3911 | Can both reporter observer submissions share one allocation failure path?

Transport, Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base e71b9f4664d60f66be72f95939c1a92d82c5dbf6. ELF virtual addresses.

## Evidence

- Change types: non-ui
- Test results: Two identical object builds. All 26 single-field shifts and 535 single-byte mutations rejected. Unique hit among 98 equal-length text FDEs.
- Proof of change: [Complete comparison](results.json) improves the [guard probe](../observer-guard/README.md) from 377 versus 535 to 438 raw equal bytes and 535/535 after placing only ELF relocations. No masks.
- Runtime logs: [Offline checks](offline.log). Compile only. No target execution.

## Reproduce

From repo root prepare both locked tcp-reports builds as in
[getter placement](../../RE-012-node115-registry-keys/getter-placement/README.md#reproduce).
The probe uses their tikv-jemallocator 0.6.0 with rustc +1.95.0
--edition=2021 --crate-type=lib -O --emit=obj.

```bash
p=research/work-items/RE-012-node115-tcp-reports/observer-box
python3 -B "$p/replay.py" work/g3911a work/g3911b >"$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Observations and inference

The guard method at table slot 0x6401220 enters 0x15d2fb0. Both
0x15d3051 and 0x15d3115 request 168 bytes. Null reaches 0x15d3175
with layout (align 8, size 168). The unwind block at 0x15d3199
drops the stack future via the same destination as slot 0x64014a8.
After ownership transfer at 0x15d308b or 0x15d314b, the unwind
block at 0x15d3194 bypasses that drop. Both converge on conditional
name release at 0x15d31a6. The two labels, family descriptor, format
template, Once panic location, vtable layout and allocator bindings
are checked against the ELF. The memcpy import remains dynamic.

A two-element loop produced the shared cold blocks. Separate calls
in an exploratory model duplicated allocation failures. The probe
uses explicit global allocation to model the optimized Box path.
The byte flag type, async internals and source loop are hypotheses.
The public dispatch entry keeps the shared submission ABI general.
Its implementation, formatting, poll, drop, executor, LSDA and
whole-image identity are outside the comparison.

Propose [0x15d2fb0,0x15d31c7) from [placed.hex](placed.hex), offset
zero, as shared observer setup reached from TCP reporting. No full gate.
Next compare the three nested suspension checks in the task destructor.
