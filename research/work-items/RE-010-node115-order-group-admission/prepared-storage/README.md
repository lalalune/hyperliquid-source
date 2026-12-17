# RE-006 #3915 · Prepared vector growth and rejection ownership

Orderbook, Linux x86-64 #115 hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working base a5b4679817fb6c0dc72f2c043a2b7d993b2f2ed3.

## Evidence

Change types: non-ui

Proof of change: Previously the batch API required the final capacity and
pointer even when a row failed. Storage::Track in the order-group-admission
crate derives the descriptor, requests opaque allocation results, and
reports sized release calls in order. Existing fixed fixtures still work.

Observed ELF VAs (file offset VA minus 4096 in .text). 0x5931791 starts
[0,8,0]. After staging the successful 72 bytes, 0x5931903 compares count
to capacity. Equality calls through 0x64e8130. The complete 0x5962af0
FDE selects max(4,2*capacity), passes alignment 8 and stride 72, and only
commits the pointer and capacity after success. At 0x5963664..0x5963697
the product must fit u64 and be at most 2^63 minus alignment. For this
layout the tests against 17 and allocation size route a first growth
to 0x5963701, later growth to 0x59636cb. Null selects the alignment
and size error at 0x596370c. Overflow instead zeroes the first payload
word. The growth error call reaches 0x141e264. Rust reports these cold
exits separately and stops before panic or allocation error handling.

0x59319a5, 0x59319e2 and 0x5931bf1 release the original capacity times
56 on precheck failure, completed traversal or row failure respectively.
The last path releases prepared capacity times 72 at 0x5931c19, then
the optional capacity times 32 through 0x59322cd. Late rejection uses
0x59322ac for the prepared buffer. Zero and absent auxiliary descriptors
skip release. 0x5931acd transfers both descriptors on success. See the
batch-slot sibling for the terminator, failure payloads and group checks.

## Reproduction

Test results: From repository root on x86-64 Linux with rustc 1.95.0,
GNU binutils and Python Capstone run

```sh
p=research/work-items/RE-010-node115-order-group-admission
bash "$p/prepared-storage/check.sh"
bash "$p/batch-slot/check.sh"
cargo fmt --manifest-path src/node115-order-group-admission/Cargo.toml -- --check
```

Runtime logs: offline.log includes FDE and relocation records, disassembly,
source hashes, 23 tests per profile, Clippy and debug/release checks.
All 3060 traces per profile agree for 0..33 good rows, five routes,
three auxiliary descriptors and six failure schedules. 1260 null returns
leave the output untouched (aaaa). Premature growth changes 120 cases,
freeing length instead of capacity 474, skipping auxiliary release 414.
The 4444 batch-slot cases still give the original result digest per profile.

bodies.json records all eleven selected caller/helper edges to six
already placed dependency bodies. The replay checks their complete FDEs
against existing compiler artifacts, 8688/8688 bytes equal without masks.
Changing the last byte of each source is detected. No new window credit.
The independent standalone rustc probe of the same size/alignment emits
a 38-byte grow_one calling grow_amortized, against 100 target bytes.
The full unmatched compiler hex and relocations are retained. No target
bytes were executed, transplanted or used to fill the size difference.

## Limits

Assumes valid native descriptors and successful Rust host allocations.
Allocator names follow existing linked registrations. Pointer tokens and
state queries are synthetic. No unwinding, real allocator effects, full
caller code identity or acceptance gate claimed. Next connect 0x3bf0630
to the shared initial image, including the two distinct scan sentinels.
