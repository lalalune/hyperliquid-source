# RE-010 · Paired outcome liquidity scan

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

How does [paired entry](../RE-010-node115-exchange-spot-pretrade/)
produce the quantity, price and ordered self IDs for preparation?
The implementation is `src/exchange/src/spot_paired_scan.rs`, exported
by `src/exchange/src/lib.rs`.

## Observations

* 0x22e85ba builds a pair of iterators from books at stride 0x120.
  The first uses the ask half at +0xc8, the second the bid half at
  +0xa8. 0x22e8972 looks up the user and +0x58 on the stack holds
  the spent token. Total less hold saturates with a report. Only
  asks cap the initial lots via 0x434f580.
* 0x23ff510 walks the linked slots at stride 0x110 until the next
  option is absent, invalid or empty. It compares twenty address
  bytes at +0xf8, sums +0xe0 separately for equal and other users,
  and retains equal users' +0xf0 words in FIFO order. 0x22e6180
  consumes the cached level and appends (asset, ID) pairs.
* 0x22e8ca8 and 0x22e8e2a convert the opposite market's price at
  0x3c06980, including the reverse lookup. 0x22e8e5e..0x22e8e74
  selects the better effective price, taking the first iterator on
  a tie on either side. 0x22e8e9b accepts equality with the limit.
* Only a selected inverse level can release the user's own amount
  at 0x22e8f5f. 0x22e8fd5 prices the full other-user lots in units
  of the submitted market. The two subtractions saturate quietly.
  The inverse contribution is the lesser of lots consumed and the
  spent amount divided by the rate. The aggregate keeps the last
  contributing effective price. A positive contribution on an ALO
  row discards pending IDs and reaches 0x22ea00c.
* 0x22e9160 skips the final sweep on ALO or exhausted lots.
  Otherwise 0x22e9289..0x22e9433 collects crossing self IDs on the
  submitted book through the first level with nonzero other lots,
  including when available funds started at zero.

## Comparison and boundaries

Run `python3 -B research/work-items/RE-010-node115-exchange-spot-paired-scan/verify.py`
with the locked offline Rust 1.95.0 dependencies. The interpreter reads
the digest-pinned ELF, enters 0x22e8390, 0x5af3990 and 0x5af2180 and
stops at 0x22e951f or the corresponding timed lookup, or on the
private failure branch. It follows the timed cursor constructors,
0x50eb8f0, 0x57cba00 and 0x57cbc20. Heap growth, deallocation,
memcpy and arithmetic diagnostics use controlled boundaries.
No node code runs natively. The ring inputs include wrap, both
balance representations, one-byte address differences, ties, holds,
absent mappings, complement bounds and multiplication overflow.

Each entry produced the same 998 results as the reconstructed Rust.
The projection includes 755 direct, 144 inverse, 45 ALO and 54 failure
results, with active price or failure byte, size, diagnostic count and
ordered asset/ID pairs. It excludes pointers, capacities, inactive words,
padding and diagnostic locations. Raw inputs and separate projections
are retained under ignored `work/exchange115/spot-paired-scan/`.
`records.json` pins their hashes, FDE extents, calls, slots and 57
single-byte negative controls. Two initial controls had identical
outputs on the original inputs. The held-balance subtraction needs
a funded case (37) and the tie choice needs a tie (9). Both now
detect the respective instruction change on all three layouts.

The typed input assumes valid linked books, metadata and capped
orders from pretrade. Tree price cursors, corrupt links, allocation
failure and the remaining operation construction, cancellation,
placement and settlement are outside this check. No milestone
or byte-equivalence claim is made.
