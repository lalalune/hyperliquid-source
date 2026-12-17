# RE-001 / #3906 · Fragment iterator bounds and list lifetime

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The proposed #11329 model at bfaa6b934d accepted a null list as a
constructed iterator, with a sequence index of zero. [Prior results](before.log)
record that outcome for the raw and cache constructors with None, 0 and
2^64. This obscured the difference between the optional bound and the
required list when replaying construction and Valid from the same inputs.

[Static replay](static.log) pins the complete FDEs, decoded constructor
paths and 20 instruction anchors. In the raw constructor the list stored
at +0x68 is read at +0x18 and +8 at 0x5f31444 and 0x5f3144b. This sets
the base sequence and fragment end. The slice pointer is stored directly.
The cache path loads the list at 0x5f3162e and stores it at 0x5f31645.
At 0x5f31670 it tests the optional slice, then its length. A present
zero-length slice becomes null before the store at 0x5f31699. Both
branches still read list +8 and +0x20 at 0x5f3167e and 0x5f31683,
so the initial sequence and shadow point to the end.

A missing list violates the precondition of both constructors. The model's
ValueError identifies an unsupported input. No native exception or return
value is inferred for invalid memory. The distinct Valid method branches
on a null +0x68 at 0x5f2e8fd. The destructor independently checks the
+0x60 and +0x50 control blocks. The tests separate these cases, including
a pointer cleared after construction and a valid fragment at index zero.
Integer pointer spellings use the low qword. Opaque live inputs must
supply the list, slice or release interface used by the model.

Run at the repository root with Python 3 and Capstone 5.0.7.

```sh
p=research/work-items/RE-001-fragmented-tombstone-iterator-115
python3 -B "$p/list-preconditions/replay.py" | cmp - "$p/list-preconditions/static.log"
python3 -B tests/test_fragmented_tombstone_iterator_115.py
python3 -B "$p/verify.py"
```

[Offline results](offline.log) include seven separate source substitutions.
Each changes one condition or constructor field in memory, then runs the
same tests. This leaves other iterator families, concurrent lifetime and
concrete application ownership open. No registry or gate changes.
