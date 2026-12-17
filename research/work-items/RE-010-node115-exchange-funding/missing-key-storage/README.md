# RE-010 #3919 exchange missing-key storage lifetime

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision 75b2b72e8151d2333f343a14fb4e436838cfdd5f. The sibling
exclusion-descent replay stopped at the append edge. This binds that edge
and sized cleanup to existing independent compiler records and tests the
actual FundingBatch growth trace. New harness MIT. Prior Rust alloc and
jemalloc records retain their licenses.

## Reproduce

Run from repository root on Linux x86-64 with rustc 1.95.0, Capstone 5.0.7,
Python 3.12 and GNU binutils 2.42. Only the authored capacity probe runs.
The offline log includes the locked input hashes, ELF VAs, compiler symbols,
FDE bounds, relocation rows, selected instructions and complete growth trace.

```bash
p=research/work-items/RE-010-node115-exchange-funding/missing-key-storage
bash "$p/run.sh" > work/storage.log
diff -u "$p/offline.log" work/storage.log
```

## Evidence

Change types: non-ui

Proof of change: Inside FDE 0x2bdf8f0, 0x2bdfb78 initializes the stack
descriptor at +0x280 to (0,8,0). The comparison at 0x2bdfd88 skips growth
when length differs from capacity. Equality reaches 0x2bdfd9e via slot
0x64e78a0. Five RELATIVE slots resolve to 0x5962380 but only this one
reproduces the physical call displacement. Both paths converge at
0x2bdfc87 to reload the pointer, store the key and advance length.

At 0x5962380 the candidate is twice capacity with minimum four. Size and
alignment are both eight at the direct call to 0x5963650. For positive
in-range requests on this path, alignment below 17 and no greater than
size selects the ordinary malloc or realloc edge according to old capacity.
Failure tag one branches to the call via 0x64df498. At 0x2bdfdc7 zero
capacity skips cleanup. Otherwise 0x2bdfde2 calls sdallocx via 0x64df4a0
with the stored pointer, capacity times eight and flags zero. For the
10,000-key fixture this implies 131,072 bytes despite only 80,000 live bytes.

Test results: 13/13 growth events agreed over 10,002 ordered missing reads,
including both keys beyond the cutoff. Five shifted slot destinations, four
same-callee alternative slots and a changed minimum were rejected. Six
previously registered helper FDEs rechecked raw equal over 8,688 bytes
without masks against the archived linked outputs listed in the log.
The ordinary crate release call at collect_reads +0x313 references a
43-byte grow_one. Checked ThinLTO at +0x283 references a 38-byte body.
Both differ in extent from the 100-byte target. No aligned credit or
registration requested. The archive comparison does not repair those builds.

Runtime logs: [offline.log](offline.log), [run.sh](run.sh) and [verify.py](verify.py).
ELF .text file offsets use VA minus 0x1000. Allocation success and valid
vectors are premises. The probe checks capacity, order and length, with no
claim about host allocator selection, unwind behavior or exact layout of
the parent. No gate change. Next compare the rate map handoff to the
settlement call across the 64 to 65 entry representation switch.
