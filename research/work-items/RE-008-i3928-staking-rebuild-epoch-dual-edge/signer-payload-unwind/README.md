# RE-008 #3928 signer payload exception and cleanup paths

Staking diagnostic dependency. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 4e0a528a1a689ae09796441cea230126f4955f8e. MIT replay adapted
from signer-unwind. Upstream sysroot licensing unchanged.

## Evidence

Change types: non-ui

Test results: Linux x86-64 rustc 1.95.0, GNU ar 2.42, Python 3.12.3,
pyelftools 0.33 and Capstone 5.0.7. Repository root, assertions enabled.

~~~bash
d=research/work-items/RE-008-i3928-staking-rebuild-epoch-dual-edge
bash "$d/signer-error-dispatch/replay.sh"
p=$d/signer-payload-unwind
python3 -B "$p/check.py" >work/i3928/payload-unwind.log
cmp "$p/offline.log" work/i3928/payload-unwind.log
sha256sum -c "$p/MANIFEST.sha256"
~~~

Used --reuse-deps with sibling locked inputs, ThinLTO threshold 160.
Both builds yielded archive SHA-256
7fe283517b74834dc7506410bdce52c37e5a0fd3e9b5dc97fbec2a4b47dbeea7.
Runtime logs: offline.log, static only. Replays the full text comparisons
and earlier signer-unwind log before checking the std and alloc objects.

Proof of change: the dispatch, writers and reserve packets checked FDE
ranges. Here each section's PC32 reference selects an object record,
including cold section names for alloc. 502/668 FDE bytes agree raw.
All 23 records agree at full length after placing the CIE distance,
function PC and three LSDA pointers. No mask or padding adjustment.
Shared CIEs at ELF VAs 0xca6ed8 and 0x103d604 match after resolving
the latter's indirect personality. The comparator rejects truncation,
one bit flipped per byte and off-by-one FDE relocation destinations.

Three exception tables at 0x3feeec, 0x40003c and 0x400030 match all
44 bytes raw. Seven intervals have decoded boundaries. Four cleanup
entries produce eight static paths. At 0x5c8134a the handler skips
deallocation on signed nonpositive size. FormatStringPayload::get
at pad 0x5caa142 and take_box at 0x5caa23f and 0x5caa251 skip on
zero. Both take_box pads share the call at 0x5caa261. Each path
reaches the verified _Unwind_Resume PLT jump at 0x63f0a50 with zero
or one call via 0x64df4a0. The allocator name comes from object RELA.

No additional first-party staking windows or gate requested. Shared
metadata requires deduplication. Actual exception selection, allocator
and personality implementations remain unresolved. Next compare
the rust_oom body at 0x5c9af00 and its downstream diagnostic operands.
