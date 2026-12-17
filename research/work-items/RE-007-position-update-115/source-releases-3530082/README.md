# RE-007 #3916 risk | Retire position source nodes through both passes

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 51a425909d25ad54b5d73da7a89b5a727dabd8ee. Previously
the source retained a flat backing image with no retirement events.
src/node115-position-transition/src/{tree,physical}.rs now expose source
offset and allocation size during removal and exhaustion, including the
handoff to a ring. Existing entry points use a no-op observer.

## Reproduce

Run `bash research/work-items/RE-007-position-update-115/source-releases-3530082/replay.sh`
at repository root. offline.log contains versions, hashes, FDEs, selected
raw disassembly and outputs. The replay uses the previous caller harness
with a temporary edit for the new removal signature and trace.sed for the
new release callback. The first adaptation left the old removal mutant
inert after rustfmt split the method chain. See negative.log for the
unexpected success. The corrected mutation targets the method directly.
Historical files remain unchanged. Static parsing and independent local
Rust probes only.

## Evidence

ELF .text VAs minus 4096 give file offsets. In the position deletion
chain through 0x39037b2 and 0x35b8800 (see tracking-link-35b8800),
the sibling merge at 0x352fcb0 selects 0x328 or 0x388 bytes at
0x352ff67 and 0x3530001. After moving children and updating links,
0x3530082 passes the discarded sibling through slot 0x64df4a0.
0x3903830 clears the new root parent before 0x3903842 releases the old
internal root. The conversion path at 0x3ce5ee9 and 0x3ce5f66 and the
residual call at 0x4206408 consume the remaining tree. The decoded
forward cursor saves parent and edge before release and drains the
right spine on the last unsuccessful next.

## Implementation and comparison

Change types: non-ui
Proof of change: probe.rs pairs each live standard map allocation with
a rebased image offset via key/value references and checked strides.
A fixed-size System allocator observer captures only deallocations inside
one remove or next operation. No addresses are exported. Every prefix
and returned row is compared, including misses, shuffled insertion,
descending and mixed deletion and repeated exhaustion. For 20 ascending
caller fixtures the reference switches to draining below 32 after a
lookup. The full merge must report that same sequence. This layout
oracle relies on the matched rust-alloc dependencies. Separately,
compare.py checks the actual callback stream interleaved with cursor
coordinates against decoded #115 instructions on repaired images.

Test results: 39 locked tests per profile. Per build 34,831 removals,
22,952 next calls, 5,454 repair and 3,638 drain releases including
1,280 internal releases. Across 45 decoded images 769 releases and
5,211 row coordinates matched. Also replayed 90 removal sequences,
66 caller cases and 78 instrumented cases (overlapping sets).
Runtime logs: offline.log. No comparison masks.

## Results and limitations

Successful operations on valid disjoint images with returning callbacks
only. Retirement is observable while storage remains owned as one image.
No allocator internals, error cleanup, panic ABI, new placement or gate
claimed. Next trace destination retirement when the first writeback
converts a short tree during snapshot iteration.
