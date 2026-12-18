# RE-001 #3906 · Which unit-key vote map uses 0x2da38a0?

Foundation, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison from ab001cbd19. FDE 0x11a1cec spans the complete ELF VA
range [0x2da38a0,0x2da39a8). Only this target extent is new.

## Observations

[tracker.py](tracker.py) checks these direct calls from reader FDE starts.
All five readers call the same row destructor as the builder.

| Reader | Element call → callee | Constructor call | Drop call |
|---|---|---|---|
| 0x280cc80 | 0x280cd7f → 0x2650600 | 0x280ce15 | 0x280ce80 |
| 0x2814ea0 | 0x2814f68 → 0x1ba1e80 | 0x281501a | 0x2815072 |
| 0x27e9530 | 0x27e95cd → 0x1ddc190 | 0x27e9696 | 0x27e964b |
| 0x2795c50 | 0x2795cf1 → 0x1db9bd0 | 0x2795db1 | 0x2795d6f |
| 0x27b8530 | 0x27b8607 → 0x1adafa0 | 0x27b86fa | 0x27b878c |

The first reader caps its hint at floor(1 MiB / 40) at 0x280cca1.
The [MessagePack comparisons](../RE-008-alt-vote-trackers/) name
unit and UniqueKeyState for the first two. The third calls the
[JSON unit reader](../RE-001-foundation-unit-key/) through
0x1ddc2ac and the value reader at 0x1ddc384. Two cleanup calls
from this tuple reader also occur in the row destructor. The second
and fifth paths both use 0x1adafa0 and 0x1ac2c80. The log preserves
these edges. Complete attribution of all enclosing trackers is open.

The split at 0x2da38c1 sends lengths 0 and 1 to deque shrink with
minimum zero. Lengths 2 through 20 reach the failure tag
0x8000000000000001 directly. At 21 or more the call through
0x64e8330 resolves to 0x3702550 and rejoins that failure path.
No key payload comparison survives. The inferred unit key explains
this because all adjacent keys compare equal, even after sorting.

## Compiled comparison and controls

[rows.rs](src/rows.rs) uses the RE-008 type with two CValidator
parameters and a unit vote. Its 40-byte layout is checked during
compilation. [build.sh](build.sh) reuses the licensed SmallMap
constructor from [the text probe](../RE-001-node115-text-builders-2dacee0/)
and the locked spot-order dependency build. Five local codegen
units produce 222/264 raw and 220/220 outside 11 four-byte
PLT32 or GOTPCREL fields with addend -4. Four units gave 274 bytes.
The replay checks symbol roles, targets, allocator and sort slots,
unwind stub, CIE, CFI and 52 LSDA bytes. Both one-byte shifts and
a low-bit flip at each byte fail the combined byte and destination checks.

The exact same compiled body already occurs at
[0x3cbfd70](../RE-001-node115-foundation-unit-row-cleanup/) and
[0x4dbd600](../RE-001-node115-l1map-unit-rows/). Both pass the mask.
Both fail the four bindings below. Neither is registered here. This
adds one target and zero previously unseen constructor body hashes.

| Field | Role | This target | 0x3cbfd70 | 0x4dbd600 |
|---|---|---|---|---|
| +0x4a | Shrink | 0x24d0530 | 0x456b4a0 | 0x58076c0 |
| +0x83 | Row drop | 0x2326710 | 0x3da63d0 | 0x5b4de30 |
| +0xbb | Vector drop | 0x2ded720 | 0x3d01b90 | 0x4df1640 |
| +0xf6 | Deque drop | 0x2def650 | 0x3d034e0 | 0x4df2600 |

A five-unit rlib linked with four-unit ThinLTO reproduces all five
direct Rust helpers outside their fields. The four above give
336/362, 170/196, 78/94 and 177/205 raw. The shared sort gives
280/322 after linking, versus 328 bytes locally. Its inner sort
0x3eb96f0 gives 1152/1180. Shrink cleanup 0x248a140, row cleanup
0x2304f60 and deque loop 0x24af0b0 also qualify. This link uses
the 196-byte destructor at the sort cleanup where #115 calls the
276-byte 0x3da63d0, previously compared by the other unit-key probe.
All helpers and readers are uncredited here. Recursive identity,
indirect callers, final linking and component identity remain open.

## Reproduction

Run from the repository root on x86-64 Linux with assertions enabled.
[offline.log](offline.log) records versions, caller checks, both
body hashes, relocation operands and helper comparisons. The script
builds twice in fresh directories. Neither linked executable is run.

```sh
p=research/work-items/RE-001-node115-unit-builder-2da38a0
bash "$p/check.sh" >work/unit-replay.log
cmp "$p/offline.log" work/unit-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
```
