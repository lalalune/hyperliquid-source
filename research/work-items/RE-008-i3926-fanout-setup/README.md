# Broadcast setup on node #115

RE-008 #3926. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Offline analysis with the ELF as data. No captured execution or network activity.

**The code remains unmatched.** The previous
[constructor build](../RE-002-i11364-unwind-sweep-link-fanout/README.md)
has the same 1,050-byte extent and unwind record as 0x57e7b00..0x57e7f1a.
It matches 828 bytes raw and 818 of 1,006 outside compiler fields.
This packet registers that original object and checks what the 188
fixed differences mean for the input to the common loop.

## The five paths

[verify.py](verify.py) reuses the original verifier's field roles,
offsets and node destinations. Binding the 11 compiler fields leaves
every difference in offsets 22 through 295. [prefix.py](prefix.py)
compares decoded normal paths starting at +20, after the shared saves,
stack allocation and frame-pointer copy. Branch decisions use 1 for
taken and 0 for fallthrough.

| Decisions | Storage |
| --- | --- |
| 00 | tree with root |
| 01 | tree without root |
| 100 | contiguous ring |
| 101 | ring crossing the end |
| 11 | empty ring |

For each path, the two decodings produce identical expressions for
the branch conditions, ordered table reads, stack slots and registers
at loop entry +317 except R12 and R15. The node holds the table pointer
in R15 and saves the nanoseconds on the stack at +12. The model uses R12
and carries the nanoseconds in EBP before storing them at the same slot.
The tree arm in the node also moves a one-byte condition through SIL.

The loop starts with a comparison that replaces the incoming flags.
Normal control-flow traversal checks that neither differing register
is read before replacement. The trace-set path writes R15 and R12 at
+484 and +501. The epilogue restores them at +966 and +972. The code
from +296 through the end agrees after observed call placement.

The symbolic check assumes separate input and stack storage, the same
clock result and System V calls with no hidden arguments in R12 or R15.
It compares expression structure, without assuming concrete link counts
or table contents. It covers normal setup, not exceptions or concurrency.

## Differential replay

The [original delivery fixtures](../RE-008-i3926-link-fanout/README.md)
supply 26 broadcasts including a wrapped ring and a 33-link tree.
The Python instruction model decodes each case twice, once from the
pinned node and once with the complete placed Rust function supplied
to the decoder. The cases agree on 68 deliveries, comparison counts,
stored frame pointers and timestamps, queue state and reference counts.
Clock, comparison and last-release hooks and the other helper bodies
are shared. The addressed-send cases are outside this comparison.

Rebuild from the repository root with Rust 1.95.0 and Python 3.12.
The existing offline harness retains compiler objects under work/.

```sh
python3 -B research/work-items/RE-008-i3926-fanout-setup/verify.py --rebuild
python3 -B -m unittest discover -s tests -p test_consensus_fanout_setup_115.py
python3 -B -m unittest discover -s tests -p test_link_fanout_115.py
```

No byte equality or acceptance gate is claimed.
