# RE-001 #17906 · LU scaling corruption checks

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Evidence

Change types: non-ui
Proof of change: The scratch directory name failed the slug check before any of five deliberate changes reached the conversion verifier. The separate offset control extracted only one function and lost its image validation dependencies.
Test results: 24 tests pass against the live module, including body count, dispatch offset, source location, call count and conversion byte controls. The verified three ranges span 955, 225 and 212 bytes.
Runtime logs: [offline.log](offline.log) includes prior errors, static replay and test results. No captured code ran.

Using the canonical directory name under an isolated root preserves all
five original expected diagnostics. The mapping control now supplies the
0x300 bytes required to cover the synthetic section and checks its last
file byte. A truncated image, the exclusive upper endpoint and an
SHT_NOBITS substitute must all fail independently. No production verifier
or captured record changed. This establishes no new byte credit.

```bash
python3 -B tools/node115_lu_f64_scaling.py
python3 -B -m unittest discover -s tests -p 'test_node115_lu_f64_scaling*.py' -v
```
