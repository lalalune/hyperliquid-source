# RE-005 #3917 bridge withdrawal storage growth and wrapped copy

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision e08070e172e1c269318cc0bfecebd3e688bb740d.
Dependency attribution rust-alloc, rustc 1.95.0 sysroot (MIT/Apache-2.0).

## Reproduce

From repository root run
`bash research/work-items/RE-005-node115-bridge-request-abi-layout/withdrawal-ring-growth/run.sh`.
See offline.log for compiler, binutils, Python and Capstone versions,
Cargo.lock and source hashes, exact build arguments and raw ELF VA bytes.
Only local synthetic probes and crate tests execute. Absolute checkout
prefix removed. No dependency changes.

## Evidence

Change types: non-ui
Test results: 16 tests per profile. Two independent object builds and 11287 differential cases per optimization level passed.
Proof of change: src/node115-bridge-request-abi/tests/slots.rs checks both sides and the tie in the full ring growth branch. replay.py now predicts capacity and split even across growth.
Runtime logs: [offline.log](offline.log)

The [withdrawal caller](../withdrawal-ring-insert/README.md) passes its
104-byte row to 0x454a6b0. Both shifting paths call 0x456f930 directly.
Full storage calls through GOT 0x64e5e58 to 0x455cf50, whose first call
through 0x64e65f8 resolves to 0x43bc210. This last FDE uses alignment 8,
size 104 and max(4, twice old capacity) for the bounded capacities tested.
On successful growth the high-address segment moves to the new end when
it is no longer than the low segment or extra space cannot fit the low
segment. Otherwise the low segment moves past the old end. Unwrapped
rows need no adjustment. The size comparisons and tie at 0x455cf80
are observable via as_slices after insertion.

## Comparison and controller recommendation

The actual optimized crate update_ring emits two wrap_copy references
and one grow reference. Each helper is identified by its own section,
FUNC extent and matching .eh_frame relocation and FDE range. The replay
evaluates only compiler R_X86_64_GOTPCREL entries using slot + addend
minus place. All slots are bound through target dynamic relocations.
There are no masks. Moving any one slot by eight breaks equality.

| ELF VA interval | Unlinked equal bytes | After placement | GOT references |
| --- | --- | --- | --- |
| 0x455cf50..0x455cfe0 | 132/144 | 144/144 | grow_one, memmove, memcpy |
| 0x456f930..0x456fb66 | 530/566 | 566/566 | nine memmove |

Both builds reproduce the existing unlinked hashes. Within these two
selected functions the placed results are 2 raw equal, 0 normalized-only,
0 unmatched. Upgrade node115-w20-unattributed-b-455cf50 in place under
rust-alloc, retaining its prior candidate. Extract the 144 bytes from
the first placed 0x455cf50 line of offline.log (last field, hex).
SHA-256 b06eb146a1af54b71cbb422d21da30d58493b0ec12c273c7d7f78b12ab439a25.
The existing node115-w20-unattributed-b-456f930 already matches.
No extra area, first-party credit or acceptance gate requested.

## Limits

The previous fixtures omitted physical split during growth. The expanded
static model compares capacity, first slice length, logical rows and
outcome, 30081668 bytes per build. Successful allocations only. The
local object inlines insertion and emits a different RawVec growth
implementation. No caller byte match, recursive allocator equivalence,
runtime symbol resolution, conversion or signing claim. Next trace the
caller result fields at 0x3cde27a for the newly inserted position.
