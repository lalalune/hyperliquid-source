# RE-012 #3921 · Shared Info API role owner cleanup after the final release

Component info-api. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 2609fc09d825368b2012e84705c5692f27cfec63. MIT. Static analysis only.

## Reproduce

From the repository root with Python 3.12.3, Capstone 5.0.7, GNU
readelf 2.42 and rustc 1.95.0. The shell script builds standalone
independent Rust with std only, default unwind, debug and -O.
Only the synthetic models run, under work/mi-shared-drop.

```sh
q=research/work-items/RE-001-node115-role-cache-freshness/info-api-role-shared-drop
bash "$q/check.sh" | cmp - "$q/offline.log"
```

## Evidence

Change types: non-ui
Runtime logs: offline.log contains FDE and LSDA bytes, complete disassembly
of both drop bodies and the recovery helper, relocation rows, call sites, traces and output digests.
Test results: debug and optimized matched all 248 event sequences each,
including 216 exceptional returns. Field reversal and reversed weak release
each changed 248 traces. Suppressing recovery changed 40.
Proof of change: sibling info-api-role-owner traced only the first 161
bytes. This packet follows the whole 552-byte FDE 0x5a8bec0..0x5a8c0e8
and its 12 exception regions. ELF VAs use the text segment VA minus 4096
for file offsets, data.rel.ro minus 8192 and identity mapping in the unwind tables.

Two final decrements at 0x2aef329 and 0x2cba2b7 pass stack +0x2f30
through slot 0x64e7130. Eight cleanup edges in LSDA 0x3eaf70 distinguish
failure in the first call (+0x6c0) from the two size checks sharing
0x5a8c006 and from later field drops. Only the first lands at 0x5a8c035
and calls 0x4ef9360. Both early paths converge at 0x5a8c05c. Subsequent
failures skip completed fields. The unwind call on +0x38 reaches
0x5a5b1e0..0x5a5b241, mirroring the inline sentinel at +0x138
and conditional +0x40 drop. Both exits decrement +8 and release
0x1498 bytes only on zero for the valid owner fixtures.

## Implementation and limitations

drop.rs relies on Rust array destruction and single-failure unwinding.
check.py walks decoded control flow with explicitly modeled branch
predicates, call effects and offsets. Input axes are five masks (including
a row size overflow), label length zero or 28, optional storage
absent or present with mask 3, weak count one or two and one reachable
failure at most. The two error labels denote distinct branches, without
attributing message strings. Synthetic arithmetic controls do not model
real allocations. No double panic is injected. The three action-one
regions are checked structurally against the same helper destination.

This measures event order and primary table sizes only. No machine-code
comparison, masks, registration or gate requested. Child destructor bodies,
allocator effects and inter-thread ordering remain open. Next compare the row scan and sentinel frees at 0x4ecece0.

The initial 272-case projection assumed recovery always returned. The
156-byte FDE 0x4ef9360..0x4ef93fc checks the mask again. At the observed
stride and alignment of 16, the rounded span and size match ordinary
cleanup, including the zero mask skip. Both overflow paths reach
0x1681da0 even during cleanup. Excluded 16 combined row and arithmetic
failures from the single-failure denominator and added recovery size
events. The injected recovery mutation now falls through to ordinary
storage handling, losing the helper event.

Following the row callee changed the denominator again. The 362-byte
FDE 0x4ecece0..0x4ecee4a checks all-ones before replacing the header.
That error leaves all-ones for the recovery check, so the eight associated
fixtures are outside single-failure scope. In contrast, MAX-16 reaches
0x4ecedac after the stores from 0x649d610 and 0x649d620. The relocation
is on the pointer only. Recovery sees a zero mask and skips storage.
The normal path restores the saved mask at 0x4eceded. Thus the outer
overflow sites are structural observations only. The synthetic row fault
for non-overflow masks assumes the original header at the call boundary,
without claiming a real child failure there. The model abstracts the scan
and allocator calls, with zero live rows in the arithmetic controls.
