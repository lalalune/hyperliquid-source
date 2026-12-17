# RE-012 #3921 asset validation and owned name

Component info-api, Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 68617db1fa064ef17d79bd7d3dcffc8573ee6398.
Previously numeric.rs assumed valid assets and preselected decimals.
Independent MIT src/node115-position-integer/asset.rs resolves both
reads from a stable snapshot and owns the copied response bytes.

## Reproduce

From root run
`python3 research/work-items/RE-012-position-integer-115/asset-copy/check.py`
and compare stdout with offline.log. Python with Capstone, readelf -wf
and -rW, direct rustc edition 2021 local rlibs, unchanged Cargo.lock.
Only synthetic Rust runs. Log includes versions, source hashes, target
bytes and results. No target execution.

## Evidence

ELF VAs in [0x2c7fd80,0x2c80666), text file offset VA minus 4096.
See ../selection for group and remainder. Both entry division widths
check group against context +80 then unsigned index against +16,
stopping at 0x2c8055d on mismatch. Byte +29 in a 32-byte row from
context +8 must be below seven here. The final read at 0x2c802d5
has a distinct group and bounds path to 0x2c804f3. A failed first
bounds check flows through 0x2c80351 to a second check. Nonempty
rows call through 0x64df480 with length +16 and copy from +8 via
memcpy. Null allocation branches to 0x2c8060d. Group and bounds
are checked again after copying. Empty names skip both calls, retain
pointer 1 and recheck bounds. Final byte +29 has no such exponent
limit. Stores +32/+40/+48 carry length, pointer, length. Name and
allocator are inferred roles. Box ownership models the content only.

## Implementation and comparison

The static oracle uses decoded shifts, offsets and threshold against
packed synthetic rows. Branch destinations and call slots are checked.
Both builds agree on 23040/23040 pairs of independent stage probes,
including all decimal bytes, missing and short regions, empty names,
embedded zero, u64 high bits and out-of-range indices. The driver
mutates source storage before printing copies. The first wrong-index
mutation exposed an assumption in the test driver about which region
existed. Mutating every supplied region instead allows comparison of
all seven corruptions, each rejected in offline.log.

## Results and limitations

Stable rows make repeated checks redundant. Address tokens model
readable regions. Missing data is host rejection. Allocation failure
was not injected. No diagnostics, allocator internals, byte equality,
masks, registry or gate claimed. Next connect raw position words to
both stages and the numeric response stores.
