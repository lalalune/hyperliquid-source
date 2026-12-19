# RE-008 #3926 · Where does the optional writer test run?

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `9799616e0d2e16fc7610bbd53a4f5020998060e6`. Static analysis of two
consensus inventory callers. One new Foundation window, no gate change.

## Observations

The [caller-only lead](../RE-008-node115-consensus-owned-inventory/candidates.tsv)
at 0x563a7f0 is the destructor of an optional writer in this build.
The [tracking builder](../RE-012-node115-rw-tracking-ctor/) calls 0x5635ef0
at 0x567bcd6. Its +0x48 field goes directly to 0x563a7f0 at 0x5635efc.
The latter tests the leading word against the absent niche at 0x563a7fb
and returns early via 0x563a87a. For a present writer it requests the
lazy stream at 0x563a803, flushes at 0x563a80b and releases a returned
error at 0x563a81f. The second absence test at 0x563a82e reads +0x18.
The descriptor load at 0x563a854 uses +0x34. On unwind from the first
three calls, 0x563a8ad releases the optional file buffer.

The [validator counter path](../RE-008-i3926-validator-joint-595e810/)
instead reaches 0x59538f0 from 0x594e521 and 0x594e590. Here the caller
tests the writer before the call at 0x5953904. Rebuilding with only the
retained destructor changed from RecordWriter to Option<RecordWriter>
moves this test from parent to child. Both builds compile the repository's
DailyLiner, RecordWriter and Liner with the same declaration order. This
supports the shared Foundation attribution. A consensus caller alone
cannot establish exclusive ownership. Exact source type names and the
original compilation partition remain inferences.

## Complete ELF VA comparisons

| Interval | Rust destructor | Raw equal | Equal outside RELA fields |
| --- | --- | ---: | ---: |
| 0x5635ef0..0x5635f91 | DailyLiner | 133/161 | 121/121 |
| 0x563a7f0..0x563a8d4 | Option of RecordWriter | 185/228 | 176/176 |
| 0x5638da0..0x5638def | Registration | 67/79 | 63/63 |
| 0x5622490..0x56224f7 | Option of BufWriter of File | 85/103 | 79/79 |
| 0x59538f0..0x5953993 | DailyLiner | 136/163 | 127/127 |
| 0x5951600..0x59516d5 | RecordWriter | 169/213 | 161/161 |
| 0x5954530..0x595457f | Registration | 67/79 | 63/63 |
| 0x5945ed0..0x5945f37 | Option of BufWriter of File | 84/103 | 79/79 |

Only 0x563a7f0 is new. Seven supporting comparisons include two pairs
with identical compiler bytes. All eight match after placing the signed
four-byte PLT32 and GOTPCREL fields (addend −4) in [census.json](census.json).
[bodies.bin](bodies.bin) retains the unlinked sections. The [log](offline.log)
lists each symbol, field, destination, digest, raw difference and unwind
comparison. Object and probe CIE, CFA program and LSDA agree with the
target under the repository comparator except for four extra trailing
CFA no-ops on 0x563a7f0. No vtable operand occurs in these eight functions.

The [writer placement](../RE-001-node115-alt-line-writer-placements/)
left +0x3d in 0x5951600 open. The [buffer twin](../RE-009-i3910-storage-relocations-wave3/)
left +0x17 in 0x5945ed0 open. Both refer to the same BufWriter Drop
symbol here. The separate [RPC cleanup](../RE-009-node115-route-writer-release/)
at 0x5b0b790 supplies 0x582c410 from its +0x17 field. This binding reproduces
both operands as well as the corresponding two calls in the optional build.
Substituting the other 442-byte copy at 0x4779700 passes the masked check
and fails placement. The check also flips one bit at every byte of each
body and rejects both one-byte extent changes. The control threshold of
225 retains three bodies but shrinks 0x5951600 to 132 bytes. The previous
validator probe had 266 bytes.

## Reproduce

From the repository root on Linux x86-64 with Rust 1.95.0 (59807616e,
LLVM 22.1.2), locked offline dependencies from src/node115-base, Python
3.12.3, pyelftools 0.33 and Capstone 5.0.7. [build.sh](build.sh) combines
the batch 23 sized allocator with [roots.rs](roots.rs). It uses ThinLTO,
16 codegen units, import instruction limit 8 and inline threshold 255.
Only static inspection is supported. The probe tolerates unresolved
allocator symbols. Neither the probes nor captured artifacts are run.

```sh
set -eu
p=research/work-items/RE-008-i3926-validator-writer-563a7f0
(cd "$p" && sha256sum -c MANIFEST.sha256)
for n in c d; do
    d=work/it82/$n
    bash "$p/build.sh" "$d"
    python3 -B "$p/census.py" "$d" >"$d/replay.log"
    cmp "$p/offline.log" "$d/replay.log"
done
objdump -d -Mintel --start-address=0x563a7f0 --stop-address=0x563a8d4 artifacts/node/115/hl-node
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

## Limits

Placement uses explicit helper assignments, with target edges checked
individually. Two local error destructors have the same name. The actual
call selects the 173-byte symbol, verified against its object section.
The probe still differs in lazy open (165/354), flush (347/346), error
release (173/209), buffered drop (31/442) and registration release
(371/347). The last uses the reconstructed standard mutex. Final GOT,
allocator, synchronization and whole-component identity remain open.
Next compare the emitted flush loop with 0x1533e80 to isolate the
one-byte size difference.
