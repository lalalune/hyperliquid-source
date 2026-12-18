# RE-001 #3929 Two foundation inputs to the shared line writer

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Repository reference c7571fdad16640f50c6e88390b66b28d0e509279.
All addresses are ELF VAs with exclusive FDE ends. Static analysis only.

## Evidence and ownership

The [foundation inventory](../RE-001-node115-foundation-mapped-inventory/inventory.tsv)
brackets these intervals but the [owner study](../RE-001-node115-foundation-owner-evidence/functions.tsv)
holds both open. Caller propagation in the [eight-way graph](../RE-001-node115-eight-way-closure/README.md)
leaves the first unresolved and suggests consensus for the second.
A build of the same Liner and Writer types now accounts for both, including
the existing foundation sink, rollover, opener and shared flush flag.
Assign both to foundation. The users do not add consensus copies.

| FDE | Incoming calls | Raw equal | Equal outside fields | Fields | LSDA bytes |
|---|---:|---:|---:|---:|---:|
| 0x14c38a0..0x14c3947 | 5 | 149/167 | 147/147 | 5 | 16 |
| 0x1546380..0x1546566 | 2 | 448/486 | 446/446 | 10 | 24 |
| 0x14c37f0..0x14c389b | 96 | 149/171 | 139/139 | 8 | none |
| 0x154f2a0..0x154f324 | 0x154644e checked | 96/132 | 96/96 | 9 | 28 |

The append and release are shared controls, already compared in
[stream release](../RE-001-node115-foundation-stream-release/README.md) and
[RE-012](../RE-012-node115-json-line-writer/README.md). Only the first
two rows enter the [new working set](../RE-001-node115-error-object-tables/README.md).
[census.json](census.json) records for the first three rows every direct or GOT-resolved incoming
site from the pinned scan, its enclosing FDE and the actual instruction.
Unresolved indirect transfers are outside these counts.

* At 0x25ed5c4, 0x25eef17, 0x50e22ac, 0x50e44e8 and 0x50e884d
  slot 0x64e0018 selects 0x14c38a0. At 0x25eeef5 the caller completes
  a three-word descriptor and passes its address in RDX. Length equal
  to capacity takes the grow path at 0x14c3901. The writer appends LF
  and passes the incremented length to the sink at 0x14c38d2. It frees
  nonzero capacity on success and unwind. An owned String fits, though
  these operations do not prove UTF-8.
* 0x542842e and 0x542862b use 0x64e0fa8 for 0x1546380. The rollover
  call at 0x15463b2 precedes testing the optional liner at +72. On
  replacement, 0x1546445 builds the new 80 bytes before 0x154644e
  drops the previous liner. A landing pad copies the replacement during
  unwind. The slice goes to 0x14c37f0 at 0x15464c5 unchanged. The
  writer stores 12 time bytes at +156 and checks +170 and the global
  byte 0x64ffe50 via 0x64e0f88 before optional flushing.
* Both calls resolve to the same compiler symbol in their object.
  The full 171-byte control includes GOT calls to the gate and cold
  write path. This differs from the 169-byte direct-call control of
  [the metric writers](../RE-001-node115-metric-frames/README.md).
* The drop symbol reached by the replacement also matches. Calls at
  0x154f2c9 and 0x154f2fd both select 0x154ea30, the optional buffer
  drop on normal and cleanup paths. This next callee is 125 bytes in
  the probe against 133 in the target. Its bytes remain a negative
  control. No inherited equivalence for either call.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12.3, Capstone
5.0.7, pyelftools 0.33 and Cargo/rustc 1.95.0. Neither the probe nor
the node runs. The scan can be reused if its digest agrees.

```sh
d=research/work-items/RE-001-node115-liner-inputs
mkdir -p work
python3 -B research/work-items/RE-001-node115-eight-way-closure/scan.py
python3 -B "$d/census.py" > work/liner-inputs.log
diff -u "$d/offline.log" work/liner-inputs.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

[build.sh](build.sh) uses the pinned MIT RE-012 probe, its vendored
crates and Cargo.lock (5c89e3a522092b86793ae815d5cf83f67d1ec30f068c16c6f15cdd804ebbff67).
Release defaults with ThinLTO, overflow checks, save-temps and three
jobs. [inputs.rs](inputs.rs) adds two entry points and two compilation
fixtures to keep Liner drop out of line. The build borrows the time
inside line and due. A diagnostic borrowing the path in the constructor
stand-in keeps the move from the rollover result. Its empty-path check
is a probe choice only. Without that diagnostic the byte writer measured
455 bytes. The original by-value time model with inlined drop gave 550.

Two fresh builds reproduce the same [original object bytes](bodies.bin)
in table order. The comparator accepts only the listed four-byte
PLT32 and GOTPCREL fields with addend -4, checks opcode, symbol role,
signed destination, RELATIVE slots and the memcpy GLOB_DAT import.
Each single-byte mutation, truncation and extension fails. Keeping
the temporary Line live through flush yields the right length but
changes eight stack displacements. Its bytes are retained in census.json.
The FDEs agree outside CIE, PC and LSDA pointers. PC and LSDA addresses
are decoded and the three exception tables agree byte for byte.

Names, source-module boundaries and branch intent remain inferences.
No claim for complete constructor, destructor, gate, serializer, libc,
allocator, CIE, personality, dynamic dispatch or whole-program linkage.
No gate change. Next resolve the eight-byte difference in 0x154ea30 while retaining
the caller layout.
