# RE-001 #3906 · What gets dropped if the sequence count overflows?

Foundation, Linux x86-64 node #115, ELF virtual addresses, exclusive ends.
Target `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 7d6b824a75 plus the sibling
[overflow site comparison](../RE-001-node115-foundation-visitor-overflow/).
Static analysis only. No captured or probe executable ran.

## Observations

The site comparison identifies 36 sequence visitors among the 422 FDEs
starting in [0x372eed0,0x377cfe0). This follow-up binds each call at the
count check to its own LSDA row, follows the landing pad and compares
the destructor chosen by the compiler. The [bulk unwind comparison](../RE-002-node115-unwind-comparison/)
already compares exception tables. Here the question is which cleanup
a particular call selects and how far its Rust model agrees.

Each of the 36 calls through slot 0x64df520 to 0x1681da0 lies inside a
cleanup row with action zero and a nonzero landing pad. The panic call
is the only call in that row. Following both sides of conditional jumps
from the pad gives two cases, assuming cleanup calls return normally.

* In 23 visitors the pad tests a saved word, skips deallocation for
  zero, otherwise loads the next word into RDI, passes the first word
  times a constant in RSI, clears EDX and calls through 0x64df4a0 to
  0x635de30. Both paths restore the exception argument and call
  0x63f0a50. The objects name sdallocx or _rjem_sdallocx and
  _Unwind_Resume respectively.
* In 13 visitors the pad calls one out-of-line helper before resuming.
  All 13 destinations reproduce the corresponding Vec drop glue. For
  example, the call at 0x3767727 in [0x3767400,0x3767787) has FDE
  0x1209040 and LSDA 0x2c5ac4. Its row [0x3767720,0x376772d) selects
  0x376776c. The call at 0x3767774 goes to [0x36cf4e0,0x36cf536).
  Even the distinct count comparison at 0x376bca1 uses this form,
  via 0x376bea2, pad 0x376bed3 and call 0x376beed to 0x36cd660.

The first case supports a capacity and pointer pair for accumulated
rows. The multipliers range from 16 to 112. Each independently gives
the immediate in a comparison within the first 80 bytes of that
visitor as floor(1048576 / multiplier). At 0x3775820 the two LEAs
on the cleanup path form 5 times the saved word, then the original
plus four times that product. The 21-byte stride predicts 49932,
observed at 0x377583e. One more row would exceed 1 MiB. This allocation
limit is distinct from the sequence count overflow.

## Comparison

[build.sh](build.sh) reuses the existing MIT probes and their locks.
The [spot state](../RE-008-alt-spot-evm-outcome/) consumer reproduces
31 visitors. [SmallMap](../RE-001-node115-foundation-smallmap-content-wave5/)
supplies 0x376b890, 0x37752e0 and 0x37777d0.
[Rows](../RE-001-node115-p06-l1map-readers/) supplies 0x376bb90 and
[the tracker build](../RE-008-node115-vendored-p02-decoders/) supplies
0x377adc0. A fifth [EVM probe](../RE-011-alt-evm-decoders/) tests
another instance at 0x376b890. The initial spot consumer link lacked
the _rjem_* definitions. The comparison uses post-ThinLTO ELF objects
with the final link disabled for every build.

Two fresh builds yield the same records for all 36 complete visitor
FDEs and 13 complete helper FDEs. No raw-equal functions. The visitor
comparisons give 22,943/24,868 raw and 22,860/22,860 outside 502
four-byte object fields. The helpers give 1,429/1,596 raw and
1,420/1,420 outside 44 fields. These are already registered ranges.
There are 27 distinct visitor and 11 distinct helper body hashes.
The 139 candidate bindings include layout alternatives and repeated
bodies. No new windows, gate change or denominator claim.

The [checker](verify.py) compares all 1,544 bytes of the visitor
exception tables as emitted, including padding. The visitor frame
comparison reuses [replay.py](../RE-001-node115-foundation-json-time/replay.py)
and separates the personality reference, CIE distance, initial PC and
LSDA address. It checks the target personality slot 0x64efa28 resolves
to 0x5cad7b0. It rejects truncation of each call-site table. Opcode
flips at panic, cleanup and resume fail code comparison. Flipping a
low displacement bit at each of those 108 calls survives masking and
changes the resolved target or leaves an unresolved slot.

[offline.log](offline.log) gives each caller, FDE, table, call and
landing address, raw instructions and call-site rows. Inline records
include the stack displacement, stride, limit and instruction bytes.
Build records include the full LSDA and all matching compiler symbols.
Helper records list relocation offsets, numeric ELF types and addends.
Visitor field lists are the original registry lists checked against
the objects. Each deeper tuple gives destination, target size, object
size, qualification and object hash. Child lines independently check
the registered body and identify its source packet.

## Limits of the model

Two helpers, 0x36cf4e0 and 0x36d96c0, have identical unplaced bytes.
Their fields at +8 call 0x3da5ec0 and 0x3da77d0 respectively, with
different extents of 308 and 292 bytes. The other identical pair is
0x36d00e0 and 0x36d81d0. A matching outer destructor cannot uniquely
identify the row type.

Of seven deeper Rust destinations called by these helpers, only
0x3da32e0 also matches in the same build. In particular, at 0x376b890
the SmallMap layout model and the EVM L1Map model both reproduce the
visitor, LSDA and 94-byte drop at 0x36d4b30. Their next bodies are
164 and 413 bytes versus 429 at 0x3da4ed0. A separate
[352-byte inner row model](../RE-001-node115-foundation-inner-vector-cleanup/)
reproduces that body. It does not establish either surrounding type.
Next test a visitor with that inner stride and an out-of-line element
destructor in one build. Runtime reachability, exceptions thrown during
cleanup, remaining caller operands, helper frames and linked identity
remain open.

## Reproduce

Linux x86-64, rustc 1.95.0, LLVM 22.1.2, release ThinLTO with overflow
checks and v0 symbols. Python 3.12 with assertions, Capstone 5.0.7 and
pyelftools 0.33. Run at repository root with the locked dependencies
cached. Use fresh output directories. The second SmallMap and Rows
builds here used one Cargo job for scheduling. Compiler options were
unchanged.

~~~sh
set -eu
p=research/work-items/RE-001-node115-foundation-sequence-cleanup
(cd "$p" && sha256sum -c MANIFEST.sha256)
for d in work/cleanupA work/cleanupB; do bash "$p/build.sh" "$d"; done
python3 -B "$p/verify.py" work/cleanupA work/cleanupB >work/repeat-cleanup.log
cmp "$p/offline.log" work/repeat-cleanup.log
python3 -B -m pytest -q tests/{test_alt_state_decoders_115,test_foundation_lsda_call_site,test_foundation_smallmap_content_wave5_115,test_node115_p06_l1map_readers}.py
~~~
