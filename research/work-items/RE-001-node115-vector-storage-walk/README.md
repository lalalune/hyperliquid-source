# RE-001 · Node 115 vector storage and per-element cleanup

Linux x86-64 node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The original [vector study](../RE-001-vector-destructor-5d5e220-115/)
records the 929-byte interval 0x5d5e220..0x5d5e5c1. Do all assignments
of short and heap storage to the eighteen strings follow that order,
including both entry points to the element advance and the storage tail?

The independent check decodes the authenticated FDE. The twenty loads
through RBX select three strings, the two tree heads at +0x318 and
+0x2e8, and fifteen more strings. Both final-field paths increment RBX
by 0x3f0 and loop to 0x5d5e240. At 0x5d5e580 a null base skips the
delete. For a non-null base, the tail at 0x5d5e594 passes the difference
between capacity-end and begin, including spare storage.

The synthetic model check derives field order from those loads. It
covers every one of the 262,144 inline/heap assignments. Capacities
include 64-bit carry. The mixed case checks both trees and vectors
of zero through three elements with one fixed allocation. Data does
not include runtime observations, user fixtures or original source.

On #8821 (`4e62e886d64f79f9a393f0063e26ad44686cfc4c`), keys comparing
equal to a field name could still stand in for that field. The negative
control failed on `begin_present`. Require exact built-in string keys
before dispatch in both the vector and the element. This is a safeguard
on the Python representation. Native fields are addressed by offset.
The observed order for valid inputs is unchanged. No additional byte
coverage is claimed.

Run from the repository root with the existing #115 artifact, the
repository's `work/hl-node-115.bin` link and Capstone 5.0.7.

```sh
python3 -B research/work-items/RE-001-node115-vector-storage-walk/verify.py
python3 -B tests/test_vector_destructor_115.py
PYTHONPATH=.:tools python3 -B research/work-items/RE-001-vector-destructor-5d5e220-115/verify.py
```

The [offline comparison](offline.log) also records the original verifier
result. Unwinding and malformed native pointer traversal remain outside
this model.
