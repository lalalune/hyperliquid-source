# RE-010 #3914 · Capture ledger records into owned storage

Linux x86-64 l1-shared, node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 413a7648d2c467e73fe5dd7bc05ed71aac8179ef.

## Reproduce

From repository root, rustc and Cargo 1.95.0, binutils 2.42, Python
3.12.3 and pyelftools 0.33. Only synthetic Rust probes and tests run.

```sh
set -e
mkdir -p work
d=research/work-items/RE-005-node115-event-context-id/record-capture
for i in 1 2; do
    bash "$d/replay.sh" "work/capture$i" > "work/capture$i.log"
    cmp "$d/offline.log" "work/capture$i.log"
done
```

## Evidence

[Offline log](offline.log) records the ELF VAs, instruction bytes and
hashes of two replayed comparisons. The [caller comparison](../record-callers/raw.log)
checks the three full compiled constructors. The [send comparison](../record-send/offline.log)
checks their FDEs, call destinations and the recorder FDE at 0x51ca4e0.
At 0x51fbe23, 0x51fc5e3 and 0x51fc763 the disabled state at +0x798
bypasses the sample. Calls through 0x64e0990 at 0x51fbe42, 0x51fc606
and 0x51fc786 precede unsigned bounds branches at 0x51fbea4,
0x51fc66b and 0x51fc7fe. See [UTC](../record-utc/README.md) for
the clock attribution. On success RCX supplies the record independently
of RDX. The vector path preserves RCX in RBX, grows on equality via
0x51ca538 and copies 248 bytes from RBX at 0x51ca55d. Length increments
only after the copy. Thus the context time at record +232 survives
even when the sample differs.

## Implementation and comparison

Previously projection and append ran separately. The path-included
ledger_capture.rs now joins them for disabled or valid owned vector
inputs, using a callback for the first sample. The existing crate
lockfile and dependency graph are unchanged. The integration test
checks 129 mixed appends, every preceding byte across capacity changes,
129 disabled and 129 missing-token calls, and a failing callback.
The differential replay adapts the record-projection probe to compare
each appended row with the typed constructors and all 256 target scales.
The constructors share the identifier helper. Frozen cases in the
crate tests separately cover identifier behavior.

## Results and limitations

Two identical logs. 19 tests passed per profile, 24576 records compared
per replay. Substituting callback time at +232 failed comparison.
Initialized fill models unspecified bytes. MissingToken reports a
bounds failure without native unwind. No line or group output, actual
clock, raw vector import or complete recorder byte identity claimed.
No registration or gate requested. Next compare the group writer call
at the end of the same recorder against its typed destination.
