# RE-001 #3906 · Map loading and destruction of a pending row

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference ff6d721510. Follow the [two promotions](../RE-001-foundation-unwind-pair/)
through the remaining loader and two exceptional exits. Can the
[record model](../RE-001-foundation-record-drop/) reproduce disposal
of a pending value after its key has been separated?

The registry excludes 0x1c577e0. The [dedup-wide packet](../RE-001-i3929-dedup-wide/)
already covers those bytes. The totals below include these independent
comparisons. No duplicate credit is requested.

## Observations

ELF virtual addresses with exclusive ends. Each comparison spans one
.text FDE and one post-ThinLTO STT_FUNC. The direct E8/E9 scan finds
19 incoming sites across the five ranges. [census.json](census.json)
includes individual callers, raw differences, all operands, helper
comparisons, CFI, LSDA and compiled controls.

| Range | Direct callers (FDE starts) | Raw equal | Outside fields | LSDA bytes |
|---|---|---:|---:|---:|
| 0x1d34940..0x1d35378 | 0x23a3320 | 2514/2616 | 2508/2508 | 84 |
| 0x1c59de0..0x1c59e30 | 0x1d34940 | 63/80 | 60/60 | 28 |
| 0x1c577e0..0x1c5783e | 0x1d090e0 | 79/94 | 74/74 | 28 |
| 0x1c5cef0..0x1c5cfa9 | 0x1c577e0, 0x1c71700, 0x1d090e0, 0x26def20 | 133/185 | 129/129 | 60 |
| 0x26b08f0..0x26b09a9 | 0x1d090e0, 0x26def20 | 135/185 | 129/129 | 60 |

Five relocation-qualified windows, zero raw-identical or unmatched in
this selection. 2,924/3,160 raw, 2,900/2,900 outside 65 four-byte
fields, identical CFI and all 260 LSDA bytes. The search of equal-length
FDEs finds one peer pair, the last two rows. Their shared source occupies
185 bytes once in the 2,975-byte [object excerpts](bodies.bin).
Only dependency credit, rust-alloc for the loader and rust-core for
the four drops. No gate change.

## Interpretation and controls

The 96-byte row loader calls 0x24716c0 five times, uses 0x1cbef10
for balancing at +0x914 and calls the sorted iterator cleanup at
+0xa23. The latter calls 0x28286e0, then tests the byte at +120
on both success and unwind. Only values 0 and 1 lead to dropping
the set at +72. [app.rs](app.rs) pairs a 32-byte key with a
64-byte value containing a set and bool. With a second split_off
caller and an out-of-line owner drop, the compiler keeps balancing
and set destruction out of line. Removing the split caller yields
3,407 bytes. Using a bare set yields 3,355. Both controls still
reproduce the 80-byte cleanup outside its fields.

In the other cleanup the iterator starts at +176. After calling
0x2825260 the signed comparison at 0x1c577fe skips disposal for
the two smallest i64 values at +8. The landing pad repeats the
test. [record.rs](record.rs) models the pending row as a u64
and a 168-byte record. The 185-byte drops operate on the record
alone. The two locked decrements use pointers at +80 and +88.
Flattening the holder yields the same first 179 bytes, losing
the last panic_in_cleanup call. The 94-byte iterator cleanup
itself still matches. These are layout witnesses. Original names,
payloads and field types remain unresolved.

[census.py](census.py) validates PLT32, GOTPCREL and PC32 sites,
-4 addends, opcodes, destinations, GOT resolutions, the unwind
import, two assertion strings and three panic locations including
their relocated paths. No vtable operand was found. Each target
rejects shifts and lengths of ±1 byte, all single-bit mutations
(25,280 total) and a redirect per field. Substituting the other
record copy's helper at +0x3f, +0x4c, +0x8d or +0x95 passes masking
and fails the destination check in both directions.

## Remaining gaps

The iterator drops at 0x28286e0 and 0x2825260 and the 1,083-byte
balancer compare equal outside their fields as secondary checks.
The five-byte owner transfer leads to a 730-byte set destructor
with 692/706 equal outside fields against 0x24716c0. The two
record copies use separate pairs of helpers. Both 270-byte paths
call 0x2ccf910 at +0x29 and both 203-byte paths call 0x244be40 at
+0xb6. Six-byte callback transfers stand in for those helpers and
the 581-byte notification function. These checks leave transitive
calls and data, external callbacks, linked layout and runtime
behavior open. Next compare the insertion path at 0x1c71700.

## Reproduce

From the repository root on Linux x86-64 with CPUs 0–4, Python
3.12.3 with assertions, pyelftools 0.33 and Capstone 5.0.7.
[build.sh](build.sh) uses rustc 1.95.0, LLVM 22.1.2, the sysroot,
ThinLTO, opt-level 3, overflow checks and five or three downstream
codegen units. The record model adapts the MIT record-drop probe
and uses its share.rs. Both reuse the map-promotion allocator.
No Cargo dependencies. The no-op linker leaves unresolved symbols.
No captured or probe code runs. Both pairs of clean builds must
agree on all downstream object hashes. [offline.log](offline.log)
records the comparison output.

```sh
p=research/work-items/RE-001-foundation-bulk-cleanups
d=work/bulk-cleanup-replay
bash "$p/build.sh" "$d"
python3 -B "$p/census.py" "$d" > "$d/replay.log"
cmp "$d/replay.log" "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
