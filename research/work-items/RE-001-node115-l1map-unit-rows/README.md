# RE-001 #3906 · Why does 0x4dbd600 reject every second row?

Foundation, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree 348714e4ad. Static analysis only. No gate change.

## Observations

The foundation inventory brackets the .text FDE [0x4dbd600,0x4dbd708),
file [0x4dbc600,0x4dbc708). Decoding from the caller FDE starts
0x599a320, 0x5975fc0 and 0x59cb510 confirms direct calls at 0x599a4b5,
0x5976186 and 0x59cb686 respectively. Indirect callers remain open.

At 0x4dbd621 the unsigned length comparison splits off lengths 0 and 1.
These transfer the allocation to a ring with head zero, call 0x58076c0
with zero minimum capacity and move 32 bytes into the output. At
0x4dbd66c lengths 2 through 20 fall through to the 0x8000000000000001
tag store and vector cleanup. Lengths 21 and above first call through
0x64e8330 (RELATIVE to 0x3702550), then jump back to that same tag.
There is no comparison of two row contents in the constructor.

The cleanup at 0x5b4de30 steps by 40 bytes. It dispatches a map at
row+0 to 0x524d630 with row+8 or to 0x585cc30. The allocation size at
0x5b4de8b is capacity times 64. At 0x57db590 two cleanup paths start
at offsets 0 and 32 within that inner row. Both use 20-byte strides.

## Inference and comparison

[rows.rs](rows.rs) specializes the independent alt-l1map-bulk
constructor and alt-l1map-insert map. A unit key makes adjacent keys
equal for every possible row. The model predicts an empty or singleton
small map, otherwise None, including after the long sort. A u8 key
instead accepts distinct pairs and produces a 446-byte constructor.
The trailing word and two inner maps are layout witnesses. Their names,
payload interpretation and original key types are unknown.

Two clean rustc 1.95.0 ThinLTO builds give 224/264 raw and 220/220
outside eleven four-byte PLT32 or GOTPCREL fields. [census.py](census.py)
checks zero source fields, addends, symbol roles, call and load opcodes,
destinations, dynamic slots, resume stub, CIE and FDE instructions
with trailing zero padding and all 52 LSDA bytes. It rejects truncation,
extension and a bit flip at every byte of every qualified target.

[census.json](census.json) records 18 qualified helper extents.
0x5b16830 and 0x57dbeb0 have the same compiled bytes and destinations.
0x36d6e30 and 0x4df1640 share compiled bytes but call 0x3da63d0
and 0x5b4de30 respectively. Only 0x4dbd600 is registered. The long
sort chain includes 0x3eb96f0 (1,152/1,180 raw), 0x42e8c50
(1,022/1,044), 0x435afb0 and 0x43822d0. The quicksort Location at
0x64840e8 resolves to the same 95-byte path, line 71, column 23.

## Reproduce

Run from the repository root on x86-64 Linux with Python 3.12.3,
Capstone 5.0.7, pyelftools 0.33 and rustc 1.95.0. [offline.log](offline.log)
records the direct compiler commands, 16 codegen units, opt-level 3,
overflow checks and composite-rows allocator driver. Only independent
Rust tests execute. They check offsets, empty and singleton rings,
duplicate rejection at 2, 3, 20, 21, 64, 65 and 257, and a distinct pair.

```sh
p=research/work-items/RE-001-node115-l1map-unit-rows
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/census.py"
python3 -B "$p/register.py"
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

Regenerate with census.py --write, register.py --write and make catalogue.

## Remaining gaps

The inner B-tree destructor 0x524d630 is 359/201 bytes source/target.
0x5247710 agrees on 807/845 raw bytes but differs outside fields.
The sort cleanup 0x3da63d0 is 196/276. Next compare separate codegen
contexts for the two vector drops. Transitive calls, allocator internals,
other data and vtables, final placement and whole-ELF identity remain open.
