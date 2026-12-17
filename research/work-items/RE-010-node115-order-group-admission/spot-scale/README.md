# RE-006 #3915 · First spot order units and rejected payload

Orderbook, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on base df109208803c8a7ee34ac35da0f0319b723c6237.

## Evidence

Change types: non-ui

Proof of change: Book::first_asset previously stopped at 0x517c112.
Book::scale_first in src/node115-order-group-admission/src/conversion/consumer.rs
now carries the first resolved spot row through both exact divisions to
0x517c154 or through the shared owned rejection and input cleanup.

ELF text VA minus 4096 gives file offset. Observed at 0x593d7e0
and 0x593da30 (FDEs and visited bytes in log). Market stride 32
selects token indices at +8 then +0. Token stride 344 gives bytes
+73 then +72. Interpreting those as quote and base decimals, the
price exponent is eight minus their difference. Negative difference
takes the cold edge at 0x593d90b. Difference above eight yields
0x69, as do zero and nonmultiples. Quantity uses eight minus base,
permits zero and rejects base above eight or remainder with 0x6a.
Only successful division replaces slot +8. The 0x517c320 copy thus
retains the resolver word on price failure and the price quotient on
size failure. Metadata slices must describe the same snapshot.

Test results: From root run

    p=research/work-items/RE-010-node115-order-group-admission
    bash "$p/spot-scale/check.sh"
    bash "$p/spot-first-asset/check.sh"

Runtime logs: offline.log records versions, hashes, fixture results,
raw bytes, and prior replay summaries. Static instruction model from
0x55650b0 with synthetic memory and allocator hooks. Cold token and
subtraction cases stop before panic. Debug and release each passed
23 Rust tests, 2142 prior cases and 2544 new comparisons including
291 successes, 939 price and 750 quantity rejections, 121 failed
allocations and 443 cold exits. Both division widths visited. The
initial coverage assertion used 0x593dacb inside the preceding xor,
corrected to 0x593dacc after disassembly. A stale resolver word
would differ in 660 quantity failures. Corpus includes zero, adjacent
units, u32 and u64 boundaries and truncated token tables.

No captured execution, full compiled comparison, masks, placement
or gate claimed. Next follow the optional trigger into 0x5af1ba0.
