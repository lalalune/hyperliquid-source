# RE-012 #3911 | Can the delay writer share one validator with both lazy initializers?

Transport, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source from [directory](../directory/) and the locked [writer](../drop/)
on the 7aa1d9f3c7 base. All addresses are ELF VAs. Static comparison
of dependency integration in the report. No new ownership or gate claim.

## What changed in the connected build

The [previous link](../drop/) has 519 bytes for 0x5c9a340 vs 489 in
the target. Foundation has already [placed the reader](../../RE-001-node115-utils-two-word-fastpath/lookup-callers/).
The question here is whether its complete body and dependencies can be
reproduced in one executable with both report paths intact.

[build.py](build.py) keeps the same sources and changes the LLVM
ThinLTO import budget and its evolution factor on the final driver
link. These are compiler hypotheses. Historical flags are unknown.
Each control changes one parameter. The table gives linked symbol and
FDE sizes. No driver is executed.

| Limit | Factor | Observed result |
| --- | --- | --- |
| 140 | 0.6 | Two links reproduce 489-byte lookup, 204-byte next, 292-byte file open and 2,988-byte collector |
| 120 | 0.6 | Lookup 519 and next 214 |
| 140 | 0.5 | Sequence collector at 0x4776230 drops to 1,623 |
| 140 | 0.7 | File opener at 0x15b6b70 drops to 86 |

## Observations

The drain at 0x47718a0 reaches the constructor at 0x14c3b30 and
the lazy period cell through 0x64e0030. Its initializer 0x14c4770
uses the displacement at +28 to reach 0x64e0040. This slot points
at [0x5c9a340,0x5c9a529). At 0x5c9a477 the direct call selects
0x5c81950. At 0x5c9a4bd the allocating path selects 0x5c78aa0
which reaches the same 0x5c81950 through its +53 displacement.
Both paths reference the same embedded NUL error at 0x64c2fb8.
The reader's +368 displacement resolves to the error destructor
shared with the directory and statx paths.

* The 303-byte getenv closure uses a lock at 0x64ffff0. The operand
  at +54 refers to the same object plus eight. The checker binds
  getenv, strlen, malloc, memcpy and the allocator failure edge.
  The contended read at 0x5c844a0 and both wake paths through
  0x5c847a0 share the syscall slot. The 33 LSDA bytes include an
  unwind from the allocation failure to +245 and a terminate path.
* The other cell, 0x64f01c0, is reached on the second failed
  metadata probe. Its argument initializer 0x1568de0 remains
  **2,448 vs 2,364**. Follow the two indirect calls with native
  fields at +58 and +141 and rebuilt fields at +45 and +109.
  Both linked fields have GOTPCREL relocations with addend -4.
  The native slots 0x64e1290 and 0x64e1298 select 0x5c9a530
  and 0x5caa830. Retain the complete unequal caller without credit.
* The collector accesses adjacent BSS locations at 0x6500008
  and 0x6500000, calls strlen and memcpy and reaches the same
  vector cleanup from two landing pads. The iterator's displacement
  at +79, the environment lookup's +439 and directory helper's
  +101 all select slot 0x64dfca8 and [0x16815e0,0x16817d7).
  The iterator tests a byte against zero. The environment reader
  returns the full tag. The directory comparison still differs
  at three bytes as [previously measured](../directory/).
* Invalid argument text leads to the unwrap site in std/src/env.rs
  at 864:51. The OsString vtable at 0x64c3290 has size 24 and
  alignment eight. Both the destructor 0x5c74d40 and formatter
  0x5ca8b80 are compared. The lossy formatter one level down
  is a binding only. The LSDA routes unwind from the unwrap
  through the cleanup at +172.

## Comparison and limitations

[check.py](check.py) extends the directory comparison in memory
and reruns the complete report and directory checks on both links.
The last eleven rows of [offline.log](offline.log) give native VA,
linked VA, extent, raw equality, equality outside fields and field
count. These eleven distinct dependency bodies have **2,349/2,552
bytes raw** and **2,280/2,280 outside 68 four-byte fields**. None
are raw-equal. The 489-byte environment reader is 472 raw and
465/465 outside its six fields. All eleven CFI comparisons agree
and the four LSDAs agree through the recorded call sites and actions.

[records.json](records.json) contains both sets of bytes, PC32,
PLT32 and GOTPCREL fields, symbols, addends, decoded destinations,
unwind records and the four complete negative comparisons. The
directory checker rejects displacement changes, checks the source
relocation set and compares repeated bindings across the earlier
report. The additional dependency rows do not add registry coverage.
The earlier CFI padding differences, split literal, residual directory
test, argument initializer, remaining indirect methods, import
implementations and complete ELF layout are open. Next isolate
the extra stack storage in the initializer before the argument loop.

## Reproduce

Linux x86-64, Python 3.12.3, Capstone 5.0.7, rustc 1.95.0 and LLVM
22.1.2. From repository root after the [directory prerequisites](../directory/),
using only locked offline libraries and the same scratch Rust sources.

~~~sh
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=3
p=research/work-items/RE-012-i3911-writer-drain/environment
sha256sum artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x5c9a340 --stop-address=0x5c9a529 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x5caa830 --stop-address=0x5caa8fc artifacts/node/115/hl-node
python3 -B "$p/build.py"
python3 -B "$p/check.py" >work/environment-3911.log
diff -u "$p/offline.log" work/environment-3911.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~
