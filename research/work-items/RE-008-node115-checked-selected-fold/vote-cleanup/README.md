# RE-008 #3926 · Which vote sets does checked quorum destroy?

Consensus caller and alloc dependencies, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `54fedbb8cb9eb92458980088c6c57e52d80b81ae`. MIT harness.
Rust library MIT OR Apache-2.0. Static only.

## Reproduce

From the repository root with work/ present, rustc 1.95.0, GNU binutils
2.42 and Python 3.12.3, run

```sh
d=research/work-items/RE-008-node115-checked-selected-fold/vote-cleanup
python3 "$d/replay.py" >work/cleanup.log
diff -u "$d/offline.log" work/cleanup.log
```

[replay.py](replay.py) uses the NoVoter substitution from no-voter-edge
and the existing checked caller. [top.rs](top.rs) supplies an external
allocator ABI for ThinLTO following the RE-010-node115-signature-votes-identity
probe. Its archive is never executed. Tests compile separately with the
host allocator. No Cargo dependencies. Two identical partial links of
the five base units with PIE, checked arithmetic and import limit 70.

## Evidence

Change types: non-ui

Proof of change: the earlier no-voter-edge object had 699 and 739 byte
drop candidates. The catalogue's node115-rsc-392ea10 and node115-rsc-3935fe0
use representative layouts. This build resolves the actual three PLT32
calls from the checked predicate to both complete concrete drop bodies
in one object. The address temporary is dropped at 0x36875c8 and again
on the alternative unwind path at 0x36876f1. The NoVoter temporary uses
0x36876d5. Swapping the two symbols would fail both size and displacement
checks. Both bodies reference the same navigate.rs:600:48 record at
0x646ebc0, including its 95-byte path through RELATIVE 0x43a956.

| ELF VA | raw equal | outside fields | resolved |
|---|---:|---:|---:|
| 0x36874e0 | 522 | 516 | 548/548 |
| 0x392ea10 | 821 | 821 | 845/845 |
| 0x3935fe0 | 706 | 706 | 730/730 |

Runtime logs: [offline.log](offline.log) records source hashes, toolchain,
full FDE ranges, bytes, slot addends and controls. Text file offsets
subtract 4096, Location offsets subtract 8192. Only zero rel32 fields
are placed as destination minus field VA minus four. No other masks.

Test results: five host tests passed. Three entry and 20 field mutations
rejected. Target hash checked before and after. Checkout catalogue-check
failed on unpinned comparison evidence in tools/byte_progress.py:390.

## Limits

Refine the two existing drop labels only. No additional coverage or gate.
This does not identify the allocator implementation, LSDA or full build.
The collector is 424 versus 425 bytes with a direct driftsort call.
Next compare a PIC collector and follow its vector specialization.
