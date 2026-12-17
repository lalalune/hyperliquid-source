# RE-001 #3929 — referrer export to VecDeque shrink and unwind guard

Linux x86-64 #115, node-runtime, info-api and foundation (rust-alloc).
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 43bc72723ca75b1ce11dfd048b08930756c8afa5. MIT analysis,
reusing the repository's Rust sysroot comparisons under their existing terms.

## Evidence

Change types: non-ui

Proof of change: [both command-12 paths](../referrer-command/) feed
0x273bbe8. The callee 0x2daff70 passes a four-word temporary to
alloc::collections::vec_deque::VecDeque::shrink_to at 0x2db0013.
The prior [peer placement](../../RE-002-node115-collections-peer-relocations/)
left that body's cleanup operand unresolved. This replay closes it.

The input triple is capacity, pointer, count. Counts 0 and 1 skip
sorting. Counts 2 through 20 use core insertion_sort_shift_left
at 0x26cf880 with initial sorted prefix 1. Both memcmp calls compare
20 bytes and shift on strictly negative results. Counts 21 and up
use slot 0x64e8650 resolving to 0x4f408e0. All paths rejoin at
0x2daff99 before the adjacent duplicate pass 0x23180c0.

Both equality checks combine 16 bytes and four more via PCMPEQB,
PAND and a 16-bit mask. The initial equal pair and later equal
pairs each exchange the incoming record with the previous retained
record. Two independent byte-label projections check all 80 bytes
in each direction. The incoming record survives in the earlier
slot. Thus equal runs keep their last member in sorted order.
Input order for ties in the large sort remains unproved.

The post-pass count at +16 controls the unsigned comparison with 64.
For at most 64, the temporary holds capacity, pointer, zero head,
count. RSI is zero for shrink_to, then all four words are copied to
the result. Above 64, 0x23b5a10 takes the range ending at pointer
plus 80 times count. The result begins with 2^63 and the wrapper
uses the distinct 0x247cc70 cleanup. An input of 65 can therefore
still take the deque route after one duplicate is removed.

## Implementation and comparison

Linked ELF VAs, text file offsets VA minus 4096. Use complete readelf
FDEs in [0x24c0000,0x24e0000) of length 376 and [0x2486000,0x248b500)
of length 148. Select the respective 5x then shift-by-four address
calculations at +87 and +65. Six callers and six guards qualify.
Each guard matches its complete registered Rust body. For each
caller, remove the destinations used by the five other callers.
The single remaining guard predicts all six held-out operands in
separate trials. The one-to-one hypothesis is retrospective and
local to these bands. These trials share evidence. They do not
give six independent new byte registrations.

For 0x24d2b00 the omitted call at +363 selects 0x2487f00.
Apply S+A-P at +364, R_X86_64_PLT32 with addend -4. Preserve seven
earlier placements and compare every byte. No target bytes used as
source, zero masks. Rust 1.95.0 ThinLTO opt-level 3, overflow checks,
tikv-jemallocator 0.6.0, saved [compiler object census](../../RE-002-node115-btree-layout-census/)
at offset 47750. Reuses that build without a fresh compilation.
350/376 raw, 372/376 prior, 376/376 after. All five alternative
guards fail. Four peers leave ambiguity. Eight field corruptions
and a missing duplicate exchange store fail.

Controller candidate for replacement of node115-btl-24d2b00 only,
0x24d2b00..0x24d2c78. [record.json](record.json) contains all eight
resolved fields, source offset zero into decoded [placed.hex](placed.hex)
and both body digests. No new address coverage or first-party credit.

## Reproduce

Test results: Linux, Python 3.12.3, Capstone 5.0.7, binutils 2.42.
From repository root

~~~sh
q=research/work-items/RE-001-node115-utils-two-word-fastpath/referrer-deque-link
python3 -B "$q/check.py" >work/refdeque.log && cmp work/refdeque.log "$q/offline.log"
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

Runtime logs: [offline.log](offline.log) includes the FDE census,
raw selected instructions, placements, eight count projections and
negative controls. No captured executable or external data used.

## Results and limitations

Static branch projections assume normal helper returns. Swaps use
synthetic labels, excluding payload destructor execution. No claim
of full collection identity, panic behavior, file format or gate.
Next trace 0x231ef30 from the two state words to the 80-byte rows.
