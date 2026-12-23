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
