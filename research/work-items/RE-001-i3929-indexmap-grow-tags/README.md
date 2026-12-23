# Which capacity and failure paths distinguish the IndexMap clones?

RE-001 #3929, foundation / vendored-crates. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

All 18 complete functions in [the output](offline.log) remain unmatched.
Each line gives the entry VA, bucket size, slice clone and cleanup VA.
The 12 widths range from 48 to 256 bytes. Each immediate at +130 equals
floor(isize::MAX / width). Both allocation attempts pass that same width
in r9d. The raw table clone at +76 is shared. The bucket clone at +177
and unwind drop at +422 separate instances even at the same width.

The first allocation tries the table capacity capped by that limit.
On failure it falls back to reserving the requested length. Both calls
(+270 and +345) reach 0x5963650. The first return check differs:

| Bytes at +275 | Success edge to +357 |
| --- | --- |
| Target 80 7c 24 38 00 74 4b | low byte equals 0 |
| Probe 83 7c 24 38 01 75 4b | low dword differs from 1 |

The helper sets r12d to 1 at 0x5963682 or clears it at 0x5963723,
then stores r12 at 0x596372a. The two tests agree on 0 and 1.
Injected tags 2 and 257 distinguish them. The [verifier](verify.py)
keeps all three differences at +275, +279 and +280 in every record.
It checks all conditional destinations and rejects a flipped bit
in each of the 216 placed fields. No extra masks or edits to code.

Run python3 research/work-items/RE-001-i3929-indexmap-grow-tags/verify.py
from the root. Rust 1.95.0, ThinLTO, threshold 450. The offline build
adds inline(always) to clone, clone_from and reserve_entries in a temporary
copy of indexmap 2.7.1. The baseline kept the core clone separate.
The [probe](probe.rs) models bucket widths using a String and words.
Neither the actual key/value types nor all helper semantics follow.
[Records](records.json) show 7077/7938 raw and 7020/7074 fixed bytes,
zero raw-equal or relocation-qualified functions. Next isolate why
the first result test differs while the second matches. No node execution.

Registry note (2026-12-23): verify.py still records all 18 functions, but registers a window only for an extent
that no other packet registers. The other 17 have exact compiled matches outside relocations in
RE-005-i3912-seqmap-clones (15) and RE-005-i3912-seqmap-clones-2 (2), so only 0x4ed3490 is registered here.
