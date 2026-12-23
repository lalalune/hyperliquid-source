# RE-001 #18117 · Output paths for zero elapsed time

Foundation / RocksDB, Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference and working base `60ff6e4c092000a9bf39af8e9757b02ca6fd48fa`.
Static analysis, ELF virtual addresses throughout. No captured execution.

## Reproduce

From the root on Linux x86-64 with Python 3.12.3, Capstone 5.0.7 and
GNU readelf 2.42, use the pinned imports and registered GCC 13 outputs.

```sh
e=research/work-items/RE-001-snapshot-consumer-efda0-115/elapsed-18117
d=$e/format-edges
mkdir -p work
python3 -B "$e/check.py" >work/branches-18117
diff -u "$e/branches.txt" work/branches-18117
python3 -B "$e/callers.py" >work/sites-18117
diff -u "$e/sites.txt" work/sites-18117
python3 -B "$d/edges.py" >work/edges-18117
diff -u "$d/offline.log" work/edges-18117
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -B -m pytest -q tests/test_snapshot_consumer_efda0*.py tests/test_snapshot_consumer_8360_115.py
```

## Evidence

Change types: non-ui

Runtime logs: [offline.log](offline.log) preserves FDE bounds and hashes,
source offsets, PLT instructions, readelf -rW rows, full formatter decode
and mutations. [Prior replay](../sites.txt) supplies the arithmetic inputs.

Proof of change: The prior comparison ended at two calls with XMM0 = +0.0
for equal or decreasing timestamps. This extends both to versioned imports.

* Text saves the stream in R12 across the 12-byte label insertion
  (0x5eeff20) and elapsed calculation. At 0x5eeff4a the stream in RDI
  and scaled double in XMM0 reach ostream double insertion through
  0x63f12c0 and slot 0x64ee5b0. This distinguishes the double overload
  from an integer or string insertion.
* Map loads vsnprintf via 0x64ed730. The specialized formatter at
  [0x5eec680,0x5eec7e5) overwrites ESI with 328 and independently loads
  the same NUL-terminated %f at 0x432165 into R8. The call at 0x5eec75e
  binds directly through the PLT to __vsnprintf_chk. AL=1 at entry takes
  the vector save path. The SysV va_list at RBP-0xf0 has register save
  base RBP-0xd0 and FP offset 0x30, exactly the XMM0 spill at RBP-0xa0.
* Under successful C-locale formatting, +0.0 gives eight characters
  (0.000000). The signed comparison with 15 takes the short path to
  0x5eec7a3, copying eight bytes via memcpy, storing length and writing
  a trailing zero. With default stream settings the text counterpart is
  0. These are ABI and library inferences. The historical equal-reading
  example would instead supply 1500.0 to both interfaces.

## Implementation and comparison

Test results: Both earlier logs reproduced exactly and 45 focused tests
passed. The four full FDEs match the existing source builds raw, 6360/6360
bytes (37 + 1472 + 4494 + 357), no masks. Six independent in-memory
controls were rejected for AL, FP offset, short limit, specifier and
two adjacent GOT slots. No new build or implementation. Registry inputs
are dep-native-libraries-01 and -02, including node115-native-w2-0462.

## Results and limitations

No extra registration or gate. The dynamic libraries, locale, stream state,
allocation and error paths remain outside this comparison. The full body
comparison includes code outside the selected branches without inferring
its behavior. A remaining question is whether the snapshot writer can
produce equal nonzero readings on a normal collection path.
