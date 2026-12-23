# RE-001 #18117 · Equal and decreasing cache snapshot readings

Foundation / RocksDB, Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working base d49edcdfbe9c4b28717980aa19e166d078a4feea.
Reviewed #18118 head 6741c682eb5daf163c3c9b614ec81bbf83c93dc6.
This packet corrects the parent README's "else hi" interpretation.
The original record is preserved.

## Reproduce

From the repository root, offline with Python 3.12.3, Capstone 5.0.7 and
GNU readelf 2.42 on Linux x86-64, run

```sh
d=research/work-items/RE-001-snapshot-consumer-efda0-115/elapsed-18117
python3 -B "$d/check.py" > work/elapsed-18117.txt
diff -u "$d/branches.txt" work/elapsed-18117.txt
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Runtime logs: [branches.txt](branches.txt) records the authenticated input,
readelf -WS mapping, readelf -wf FDE, full unmasked bytes and all controls.
Static only. The interpreter handles this exact decoded sequence and rejects
unexpected operands or instructions. It never executes captured code.

Proof of change: FDE 0x3578fc covers ELF VAs [0x5eee580,0x5eee5a5).
All 37 bytes decode through ret with no calls. The two qwords at rdi+0x130
and rdi+0x128 are called last and prev following the parent layout. RAX gets
the wrapping difference. Intel-order cmp rcx,rdx replaces subtraction flags
with CF = (prev < last) unsigned. Writing EDX clears all of RDX while keeping
CF intact. CMOVAE takes the zero for CF=0, including equality. For CF=1
the difference is positive and cannot wrap. This also explains why checking
only zero or increasing timestamps missed the defect.

Test results: The 10 by 10 grid includes equal, decreasing, sign-crossing
and maximal inputs. Comparing the two formulas against decoded dataflow
gave 45/100 mismatches before and 0/100 after. Four in-memory changes
(condition inversion, nonzero immediate, reversed comparison and aliased
loads) fail the structural check. These are formula comparisons. The separate
review ran the four new regressions on the base (three failures including
last_secs 1500), then the two test files with the reviewed diff on that base
(23 passed). The standalone PR head has a preexisting non-string keyword
fixture error fixed on main at test_snapshot_consumer_efda0_115.py line 186.

## Implementation and limitations

No shared implementation edits. Existing vendor census identifies
GetLastDurationMicros and already compares 37/37 bytes. The Python name
elapsed_ns does not establish units. No Rust build, normalization, new
registration, whole-ELF claim or gate. Next check both consumers' actual
call targets and scaling, including high-bit conversion paths.

## Follow-up on synced main 2f7ae54311e75c8b8318480a693df4da778ccb6d

The synced text model now includes the reviewed change. To reproduce the
cross-consumer comparison on this revision, use the same environment and
directory variable as above.

```sh
python3 -B "$d/callers.py" > work/elapsed-sites.txt
diff -u "$d/sites.txt" work/elapsed-sites.txt
python3 -B -m pytest -q tests/test_snapshot_consumer_efda0*.py tests/test_snapshot_consumer_8360_115.py
```

[sites.txt](sites.txt) records model hashes, complete FDE hashes, selected
raw instructions, RIP-relative data and eight synthetic fixture results.
Full linear decode finds one direct helper call per caller FDE.
At 0x5eeff28 the text path passes R13 immediately after inserting the
12 bytes at 0x4382fb. At 0x5ef841f the map path passes R15. Both test
RAX and use a signed conversion for bit 63 clear. For bit 63 set each
converts (x >> 1) | (x & 1) and doubles the result. The jumps return to
0x5eeff3f and 0x5ef8436 respectively. Both DIVSDs reference the same
little-endian double 1000000 at 0x4599a0. Equal and decreasing readings
therefore reach the output calls with +0.0. A positive delta of 500000000
reaches them with 500.0. The seconds labels and the existing RocksDB
GetLastDurationMicros attribution support microsecond inputs.

All 16 model outputs agreed with the traced values under the models'
respective .6g and .6f formatting conventions. The odd 2^63+1025 fixture
exercises the low bit that affects rounding. All six single-bit changes
to helper calls, high-arm joins and divisor displacements were rejected.
Focused pytest passed 45/45. This checks arithmetic through the output
call sites. It assumes default nearest-even rounding and leaves formatter
internals, locale, runtime reachability and indirect calls unresolved.
No additional window credit for already registered RocksDB bodies.
Next question for the controller is whether the historical parent record
should reference this correction.
