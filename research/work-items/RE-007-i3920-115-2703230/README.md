# RE-007 #3920 · dex-registry · IntoIter<Order>::fold

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 3a2ab957b183a2955a8848616ff36a956d078d9c. Partial code generation experiment only.
The catalogue's extent mismatch remains open. No registration or gate change.

## Replay from repository root

Use Python 3.12.14, Capstone 5.0.7, pyelftools 0.33 and rustc 1.95.0
(59807616e) on PATH with x86_64-unknown-linux-gnu installed. Tested on macOS arm64.

    p=research/work-items/RE-007-i3920-115-2703230
    (cd "$p" && shasum -a 256 -c MANIFEST.sha256)
    python3 -I "$p/replay.py" | diff -u "$p/offline.log" -

The replay reuses the MIT RE-005-node115-clearinghouse-fold probe types,
stand-in engine and event hook from hash-checked sources. fold.rs replaces
the tail from qtys through clearinghouses. The two module choices also
produce single-change controls. No main or allocator shim. rustc emits an
event rlib and unlinked library objects at opt-level 3 with overflow checks,
16 CGUs and v0 mangling for the probe. See replay.py for exact arguments.
No generated or captured machine code runs. original.log preserves the prior
linked ThinLTO run verbatim. Its rebuilt.bin is rescored independently.
Two new runs produced identical offline.log files.

## Observations

The header entry at zero-based index 27387 points to FDE VA 0x1132e90.
Its PC-relative start and range give [0x2703230,0x27039e1), file offset
0x2702230, 1,969 bytes, 381 instructions. At 0x2703537 the result pointer
is rsp+0x210 for the call to 0x2c6a640. After the 0x1a2 test the length
comes directly from rsp+0x228. The calls to 0x2d3abc0 and 0x2775db0
use rsp+0x218. The new probe has the same relative offsets from rsp+0x1f8
(see +0x2fd, +0x32f, +0x4f1 and +0x539). The prior success-path vector
copy disappears. The node reloads the total at 0x27035bd and 0x27035f5.
After calls via 0x64e4ea8 it selects u64::MAX on carry at 0x2703619
and 0x27038bf. Both Cell builds emit two cmovb instructions, both
exclusive-reference controls emit one. Flipping the first candidate
cmovb condition in memory fails the check.

| Build | Bytes | Instructions | Mnemonic | With normalized operands |
|---|---:|---:|---:|---:|
| Prior linked |1974|380|302|85|
| Original object control |1982|382|300|70|
| Borrow only |1974|376|273|83|
| Cell only |2001|384|325|103|
| Both |1974|379|337|158|

Scores sum difflib SequenceMatcher matching blocks with autojunk off,
as in RE-005. Operand strings replace each 0x-prefixed run of at least
five hex digits with X. Target decoding starts at its VA, builds at zero.
These are diagnostic counts, sensitive to placement and unresolved object
operands. No byte masks, aligned-byte credit or equality claim.

## Inference and remaining gaps

Borrowing Ok(ref done) and allowing shared access to the accumulator
via Cell reproduce two local patterns. This does not establish original
types or aliasing. The probe assumes no interfering writes during reporting.
The candidate still rechecks the tag at +0x52d and +0x74f, has a 0x268
stack allocation versus 0x288, and exceeds the target by five bytes.
Helpers, GOT and direct calls, relocation values, data, vtables, unwind
equivalence, runtime behavior and ELF identity remain unverified. Next test
whether consuming the result can eliminate those rechecks while preserving
in-place access and both carry selections.
