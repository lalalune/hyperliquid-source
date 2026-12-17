# By-value weak release in three node 115 FDEs

Linux x86-64 hl-node 115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
RE-001 foundation, rust-alloc. The probe uses the sibling sized allocator model
and a target-informed choice of argument and payload. No captured code runs.

At 0x15bc370, 0x16b7ad0 and 0x2aa8830 the unsigned test
`(rdi - 1) mod 2^64 > 2^64 - 3` skips precisely zero and all ones.
These correspond to None and empty Weak in this model. Otherwise an atomic
decrement at +8 skips deallocation when the result is nonzero. Both short
branches land on the return at +30. The last reference passes size 216
(two eight-byte counters and 200 payload bytes) and zero flags.

The caller evidence helps distinguish a value argument from a pointer to a
slot. Each target has two direct calls after loading RDI from [rbx+0x60],
two from [rbx+0x30] and one from [rbx+0x28]. The last also receives R15
and RBX at two further sites. records.json lists E8 sites decoded from
.text FDE starts. This scan cannot establish indirect callers or the original
types. The register copies alone give no field offset.

Only release is compared for credit. Rooting drop_in_place for Weak and
Option<Weak> adds a load through RDI and yields 30 and 34 bytes respectively.
Changing 25 u64 elements to 24 or 26 preserves the by-value shape but
changes byte +18 (208 or 224). None of these controls qualifies.

The single 31-byte object section retains zeroes at +26..+29, its sole
R_X86_64_GOTPCREL field for _rjem_sdallocx with addend -4. Each linked
jump resolves to 0x64df4a0, the unique RELATIVE slot with addend 0x635de30.
Mutating either branch displacement, the first opcode or the size breaks
qualification. Mutating the slot displacement survives masking and fails
the separate slot check. Across 93 compared bytes, 81 match raw and all
81 non-field positions agree. No complete raw match or operand prediction.

From the repository root with the indexed artifact, Capstone 5.0.7 and
rustc 1.95.0 with the x86_64-unknown-linux-gnu standard library installed, run

```sh
p=$w
python3 "\$p/verify.py" > /tmp/weak-values-115.log
cmp "\$p/offline.log" /tmp/weak-values-115.log
python3 -m unittest discover -s tests -p test_foundation_weak_values_115.py
python3 tools/byte_window_overlaps.py
```

The verifier uses ThinLTO and checks the committed object, evidence, registry
and pins by default. Pass --emit to regenerate them.
