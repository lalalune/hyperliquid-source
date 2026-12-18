# RE-001 #3914 · Rate and floating-point unwind replays

The constants data change in 1e69b642 changed tools/byte_progress.py.
Both saved input lists still referenced the preceding version. At c873099191
the new verifier produced the exact same two unwind reports after replacing
that one SHA-256 in each input list. No changes to code or relocation fields,
FDEs, counts, negative results or progress. Target Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Run `python3 -B verify.py` in each of the sibling high-rate-unwind and
high-float-unwind packet directories. Each compares two isolated builds.
From the repository root run `python3 -B tools/run_tests.py --only
test_l1_shared_high_rate_unwind_115.py test_l1_shared_high_float_unwind_115.py`.
The offline log lists both historical and current report hashes. Only
the historical tool digest
`1991866b1e521273e8298f2444401bf4c80c586df3b1c51e88cbee2eee029780`
changes. The two original manifests can be verified at c873099191.
