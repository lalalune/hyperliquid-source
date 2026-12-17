# RE-007 #3916 risk | Bulk construction before a position vacancy

Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 0476d17f4b35275a71d5c4186ec3509093493b52 had online tree insertion
and a logical map conversion. Online splits do not recover bulk layout.
Independent Rust in src/node115-position-transition/src/tree.rs builds
the physical collection for 1..64 ascending unique positions with tags
0 or 1. Length 64 is the promotion case. Smaller lengths test the helper.

## Reproduce

From root run
`bash research/work-items/RE-007-position-update-115/tree-bulk-3577680/replay.sh`.
[Offline output](offline.log) includes hashes, tools, raw bytes, ELF FDEs,
GOT slots, locked tests and negative results. No dependency changes.
Static decoding and synthetic Rust only.

## Evidence

Text VA minus 4096 gives file offset. In 0x3cd25c0 the missed lookup
above 63 calls 0x388e7c0 at 0x3cd276f. After materialization and sort,
0x388e822 requests an 808-byte leaf. 0x388e89b passes root and height,
a buffered iterator (tag 3, stride 72) and a separate length pointer.
0x3cd2856 installs the result after the high-bit marker, leaving +32 alone.

Observed in 0x3577680, the loop stores 11 rows per leaf at offsets
64*i and keys at 712+8*i. On overflow the incoming pair goes to the
parent and the next leaf starts empty. First overflow allocates a
904-byte root before the new leaf. At 0x3577d2d the rightmost count
below five causes a call to 0x35255d0 with the deficit. That helper
shifts the right run, takes all but one donated row from the left,
lowers the old separator and replaces it from the left. At 64 the
leaf counts are 11,11,11,11,10,5 and separator indices in the sorted
input are 11,23,35,47,58. The former slot at index 58 remains stale.

## Implementation and comparison

Change types: non-ui
Test results: 31 tests in each dev and release profile. Default and
optimized probes each agree on 256 images and 877376 bytes. No masks.
Proof of change: the old source lacks the operation. Changing the minimum
to four or overwriting child zero causes divergence at stream byte 38154.
check.py propagates decoded operands over synthetic memory from the
initialized iterator through final repair and separately the install
stores. It assumes successful consecutive zero-filled allocations,
ordinary copy semantics and successful disposal. Pointers are offsets.
Only the reached normal blocks are modeled. No sort, duplicate handling,
allocation failure, compiled match or progress gate claimed. Next join
the 64-row build to the pending update and residual count.
