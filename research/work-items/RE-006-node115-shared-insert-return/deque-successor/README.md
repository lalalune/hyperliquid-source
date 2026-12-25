# RE-006 #3915 keyed insertion from the level deque

Orderbook, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on base 4190923548482ac3296aa74f458e236154f14328.

## Reproduce

From the repository root run
`bash research/work-items/RE-006-node115-shared-insert-return/deque-successor/run.sh`.
offline.log records versions, input and fixture hashes, full FDE disassemblies
with ELF VAs and file offsets, and results. Build directory and trailing
spaces removed. Only reconstructed code runs natively.

## Evidence

Previously owner-sequence injected a hit and value. Now the static interpreter
follows 0x591196e and 0x5911978 (also +0x2a0 in B) to derive
[0x4dce580,0x4dce7aa) and advance [0x4e188f0,0x4e18a9f).
The bounds are tags 1 and 2. With level+80 other than 2^63, 0x4dce692
calls [0x57f2e20,0x57f2fa6). The unsigned comparisons at 0x57f2e61
and 0x57f2e69 select the wrapped segment for equal keys. The final
setbe at 0x57f2ed8 includes equality in the skipped prefix. We infer
a strict successor ordered by descending order+220 dword then ascending
order+240 qword. At 0x4dce74c the remainder becomes two spans of
24-byte rows. At 0x4e18930 the first item advances by 24 and returns
its value address at +16. Empty falls through the owner's cached path.

## Implementation and comparison

OwnerState::place_deque in src/node115-priority-three/insert-return/src/splice.rs
searches a sorted logical slice and feeds place. Two plain calls establish
distinct neighbors before each keyed call. Both owners cross append/reuse,
all seven heads, lengths 0 through 7 and five unsigned queries including
duplicate equality and maximum. Synthetic rows exercise comparison and
index selection independently of how tracking populates real levels.

## Results and limitations

3360/3360 calls agreed including 1120 keyed, 420 with split storage.
74 bit corruptions rejected including selected value flips after equal
keys. Compare header scalars, totals, level, slots, ring, frame and
journal after each return. No masks. Both optimized archives agreed,
17 tests passed. Hooks remain for level lookup and maintenance, tracking,
copy and diagnostics. Spare capacity only. No compiled identity, relocation,
registry or gate claim. Next resolve the tree representation at 0x4dce63d.
