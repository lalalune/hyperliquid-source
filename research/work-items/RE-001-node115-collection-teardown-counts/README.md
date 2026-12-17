# RE-001 · First-array count width and destructor inputs

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Observed behavior

In the [counted cleanup](../RE-001-composite-teardown-51010-115/main.txt)
the load at 0x5d51055 reads eight bytes from +0x68. A zero count jumps
to 0x5d51090, skipping the count store. Otherwise the loop decrements
the register at 0x5d51065 and stores the updated qword at 0x5d5106d.
The element offset is three times the decremented count shifted left by
four. This walks 48-byte elements in reverse.

At deef13207, supplying the model with count 2^64+1 and one element
raised a length mismatch. Its low 64 bits represent one element.
The model now applies the same qword conversion as for the head count
and skips the simulated count write on the zero path. The trace only
reports the final value. No claim is made about intermediate observation
during element disposal.

## Host model boundary

The model takes exact list or tuple inputs. A subclass metaclass can
override equality, so membership in a tuple of types admitted an array
subclass both at construction and during preflight. The
[paired lists](../RE-001-destructor-5d55110-115/) and
[two trees](../RE-001-destructor-5d5e5d0-115/) also accepted a string
subclass for any of five top-level keys. The validation tests distinguish
these aliases before calling any modeled teardown. Python shape checks
are preconditions of the trace model. They have no native byte credit.

## Offline replay

Run at the repository root with the authenticated artifact. The
[log](offline.log) records all three original disassembly verifiers,
the additional [branch and shape checks](verify.py) and the model tests.
Twenty-five count cases exercise independent little-endian truncation
and twenty-five more refuse missing backing. The captured node is never run.

```sh
python3 -B research/work-items/RE-001-node115-collection-teardown-counts/verify.py
for t in destructor_5d55110_115 destructor_5d5e5d0_115 composite_teardown_51010_115; do
    python3 -B "tests/test_$t.py"
    PYTHONPATH=.:tools python3 -B "research/work-items/RE-001-${t//_/-}/verify.py"
done
```
