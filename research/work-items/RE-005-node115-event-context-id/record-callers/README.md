# RE-010 #3914 · Identifier linkage in three event constructors

Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base f00aaa6bfb03b4c52d03ea4b3193ee0ce6fe956c. L1 shared linkage into
three existing assets windows. All coordinates are ELF VAs.

## Reproduce

From the repository root with rustc 1.95.0 (59807616e), GNU binutils
2.42, Python 3.12.3 and pyelftools 0.33, in fresh work directories.

```sh
set -e
D=research/work-items/RE-005-node115-event-context-id/record-callers
for i in 1 2; do
  W=work/i3914/caller$i
  bash "$D/build.sh" "$W"
  python3 "$D/check.py" "$W" > "$W/raw.log"
  cmp "$W/raw.log" "$D/raw.log"
done
cargo test --offline --locked --release --manifest-path src/node115-event-context-id/Cargo.toml --target-dir work/i3914/context
```

## Evidence

Change types: non-ui

Test results: Both ThinLTO builds agreed, 15 release tests passed.
The build script uses rustc directly on local MIT sources with no registry
dependencies. Neither linked probe nor captured ELF was run.

Proof of change: RE-004-i3908-b12-event-log-amount-and-collect used a
stand-in mixer. The scratch copy substitutes the actual event_context
implementation from src/node115-event-context-id and its permutation.
The crate-only no_std attribute is removed for module inclusion. A direct
import inlined away the edge (565/616/613 bytes). A non-inlined public
import used GOT calls (345/379/406). Inlining into a private non-inlined
record helper preserves all three direct calls. This is a build hypothesis.

Runtime logs: [raw comparison](raw.log) contains complete caller bytes,
source helper bytes, decoded FDE bounds, object relocation names and offsets,
and linked destinations. The three FDEs starting 0x51fbe10, 0x51fc5d0 and
0x51fc750 give 312/344, 346/378 and 373/405 raw bytes. All 1031 unmasked
bytes match. Only the eight four-byte object fields per function are excluded
(two PLT32, four PC32, two GOTPCREL). The E8s at 0x51fbe8e, 0x51fc656,
0x51fc7c8 reach 0x421dc00 in #115 and the shared event_hash in the build.
The two 16-byte conversion vectors and all 2048 bytes of the scale table
match through each caller's PC-relative operands. Flipping an opcode, an
excluded helper displacement or the last byte of each data range is detected.

## Limits

Three relocation-qualified callers, zero raw-equal bodies. No additional
window credit. The 294-byte helper differs in extent from 1393-byte
0x421dc00. Time and send remain stand-ins, panic location and GOT bindings
remain open, as do integrated layout, unwinding and full identity. No gate
change. Next check the actual record bytes produced via these constructors
against the independent identifier oracle and #115 layout.
