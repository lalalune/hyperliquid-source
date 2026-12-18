# RE-001 #3906 · Asset row collection into L1Map

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static reference 3fa7fb07e4. The RE-001-node115-fde-residual-ledger
assigns the builder to foundation, deduplication to rust-alloc and
deque drop to rust-core. The caller reaches the builder from the assets
path. No caller, twin or gate credit.

## Question and observations

Can a single layout reproduce the constant-fed collection wrapper and
both its duplicate and error cleanup paths? The RE-015-i3929-constants-ownership-assets-representation
model got 274 bytes for the 275-byte wrapper. The sibling assets-dedup
packet identified a 72-byte nested allocation stride. Both packets stay
unchanged. The RE-010-i3919-exchange-scan-map builder has similar code
but calls a different dedup specialization.

| Complete ELF range, exclusive end | FDE | Incoming call | Raw | Outside fields |
| --- | --- | --- | --- | --- |
| 0x3cc5ab0..0x3cc5bc3 | 0x124cf3c | 0x4478aa4 | 244/275 | 239/239 |
| 0x3d9adb0..0x3d9af7d | 0xe62bf4 | 0x3cc5adc | 453/461 | 453/453 |
| 0x3cfd330..0x3cfd459 | 0xe56d6c | 0x3cc5ba3 | 285/297 | 285/285 |

The caller at 0x44789d0 supplies stack addresses +0xe0 and +0x60.
The builder bypasses sorting for fewer than two records, calls 0x436cfe0
for 2 through 20 and calls through 0x64e8ff0 to 0x36e3c10 above 20.
After deduplication it reloads length and tests against 64 at 0x3cc5aec.
At most 64 distinct rows go through deque shrink at 0x4566240. More
go to 0x3895120 and the first word becomes the signed minimum.

At 0x3d9ade0 the comparison spans 16 bytes followed by four more.
The exchange at 0x3d9ae21 moves the later 48-byte row to the earlier
slot on equality. Disposal scales the capacity by nine and then eight.
Both cleanup functions use 0x64df4a0 resolving to 0x635de30.
LSDA 0x2ff070 routes dedup and large sort failures to +256 to drop the
input at 0x3cf8bd0. A failed shrink goes to +235 to drop the temporary
deque. Both resume through 0x63f0a50. The tree call has no local pad.

## Model and controls

The layout witness uses a 20-byte key and a vector at +24 with opaque
72-byte elements. Stable sorting and swapping equal keys retain the last
value. The model adapts MIT RE-010-node115-reassess-rows and uses the
existing locked RE-010-i3919-exchange-l1map-from-rows probe. The two
driver consumers retain a shared specialization. Their unresolved input,
sink and allocator symbols serve compilation only. Only the separately
compiled model tests run, with the standard allocator.

Two fresh ThinLTO builds agree on all three functions, including relocation
records and unwind comparisons. Changing the element size to 64 leaves
the builder text unchanged but gives 457 and 293 bytes for the helpers.
The builder alone cannot distinguish these layouts. The joint comparison
checks all eight PLT32 and six GOTPCREL fields, including addends, symbols
and linked destinations. Both helper symbols are checked against the
builder. CIE, CFI and exception records agree under unwind_compare_115.
Neither helper has an LSDA. Full totals are 982/1,033 raw and 977/977
outside the 14 four-byte fields. Every single-byte low-bit flip, shifted,
short or long input and unrelated relocation symbol is rejected.

## Reproduction

Run from the repository root using Python 3.12, Capstone 5.0.7,
pyelftools 0.33 and Rust 1.95.0 on Linux x86-64.

```sh
p=research/work-items/RE-001-node115-l1map-asset-rows
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/cases.sh"
python3 -B "$p/census.py"
python3 -B "$p/register.py"
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

Capture used `python3 -Bu "$p/census.py" --write >"$p/offline.log" 2>&1`,
then `python3 -B "$p/register.py" --write` and `make catalogue`.
The log records build options, digests, control sizes and operand bindings.
bodies.bin holds the unchanged object text in table order. census.json
retains linked bytes, fields, caller slice and frame records.

## Remaining gaps

The original key and payload names, element alignment and element
semantics remain unknown. No vtable dispatch appears in these windows.
Other linked sort, tree, shrink and input drop bodies already have
registered comparisons and receive no new credit. Allocator and unwinder
identity, the caller's iteration after collection, full linking and
component identity remain open.
