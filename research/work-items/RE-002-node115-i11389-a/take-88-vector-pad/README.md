# RE-002 #11389 · Address filter result ownership on unwind

Foundation and info-api, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Revision aeb09e017fbe33f8b037cf4ad807d86d4de61a85. Static ELF VAs with exclusive ends.

## Evidence

The [filter comparison](../../RE-012-info-address-filter-115/README.md)
placed calls to different compiler drop bodies. The catalogue already
qualifies node115-w20-unattributed-a-2ee9260 with a log4rs Chunk label.
Equal Vec code alone cannot identify the dropped type. This replay checks
the prior collector's placed bytes against all 1518 bytes at 0x2ee5e70,
then follows its Output relocations and decodes the call-site table at
0x28f730. The outer function calls this collector at 0x2f1092b and the
short sort at 0x2f10a3e.

* Reserve at 0x2ee6352 passes one additional element, alignment 8 and
  stride 88. Its cleanup at 0x2ee641b drops the pending row at rsp+88
  then the existing vector at rsp+16 via 0x2ee6449.
* Initial allocation failure at 0x2ee6413 requests 352 bytes. Its
  cleanup at 0x2ee6430 drops only the pending row before resuming.
* The vector calls slice drop at 0x2ee9273. The 12 compiler LSDA bytes
  match 0x28fa10 raw, including cleanup at vector +58 on slice unwind.
  The two sized-release sites are 0x2ee928e and 0x2ee92ae.

## Implementation and comparison

Reuse the MIT hybrid map and Output from rows.rs in that packet and
the allocator, Take and rank probes from the sibling packets. No Cargo
dependencies. Two fresh rustc 1.95.0 object builds per setting. Follow
symbol edges through the four-CGU objects including the iterator's
source-location references. Apply only recorded four-byte relocations
with S + A - P to the destinations logged in offline.log. No masks.

| Start | Function | Raw equal | Placed equal |
|---|---|---:|---:|
| 0x2ee9260 | Vec of Output drop | 76/92 | 92/92 |
| 0x2ee8820 | slice drop | 890/934 | 934/934 |
| 0x2ecf610 | tree navigation | 342/350 | 350/350 |
| 0x2ee7f30 | Output drop | 148/155 | 155/155 |
| 0x2f0a890 | tree iterator drop | 906/938 | 938/938 |
| 0x2eda1b0 | insertion sort | 365/365 | 365/365 |
| 0x2ed0380 | recursive pivot, eight CGUs | 239/251 | 251/251 |

The other same-symbol vector differs at offsets 7,26,60,63,86 after
identical placement. A 96-byte row produces 100-byte vector drops.
Ranking the first double gives 349 bytes instead of 365 for insertion.
The four-CGU pivot is short at 231 bytes. Retain these failures.
One bit flip per byte and individual placement omissions fail equality.

## Reproduce

From repository root with Python 3.12.3, Capstone 5.0.7, GNU binutils
2.42 and rustc 1.95.0 (59807616e). Only new system-allocator Rust tests
execute. Each layout exercises 32 length/limit pairs with ring and tree
rows, checking descending second-double order, keys and retained values.

    make fde-index
    d=research/work-items/RE-002-node115-i11389-a/take-88-vector-pad
    python3 "$d/trace.py" | diff -u "$d/offline.log" -
    (cd "$d" && sha256sum -c MANIFEST.sha256)

## Results and limitations

Five ownership FDEs match after placement (2469 bytes) plus two sort
FDEs. Controller can annotate the existing vector entry with this
caller-backed alternative. No new coverage or gate. Separate builds
do not prove a common linked image, an original type name, allocator
identity, converter semantics or complete outer function. Next compare
the vector's compiled unwind frame and resolve its personality binding.
