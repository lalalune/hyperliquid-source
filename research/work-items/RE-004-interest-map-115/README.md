# RE-004 #3908 · Which duplicate mark does 0x447ab80 feed to the fold?

Assets, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline 6cd3e447ba. This follows two direct calls in the
[open interest gate](../RE-004-interest-limit-115/README.md). That build
left a 289-byte clone and a 439-byte builder. Here the same 621-byte
compiled caller reaches a 292-byte clone and a 440-byte builder in a
single build. The resulting model keeps the last price for each asset,
with the storage decision made **after** deduplication.

All four comparisons are supporting evidence. The clone already belongs
to dep-rust-alloc. The [residual ledger](../RE-001-node115-fde-residual-ledger-s3/residual.tsv)
attributes 0x3cc57c0 to foundation. The other two callees have multiple
matches. No assets window or gate change is requested.

## Reproduce

Use the repository root on Linux x86-64 with the LFS image, offline
dependencies, rustc 1.95.0 (LLVM 22.1.2), Python 3.12.3, Capstone 5.0.7
and pyelftools 0.33.

```sh
p=research/work-items/RE-004-interest-map-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/replay.sh"
elf=artifacts/node/115/hl-node
for range in '447abb8 447abf5' '3dc86b0 3dc87d4' '3cc57c0 3cc5978' '436ca00 436ca76' '4563240 456338e'
do
  set -- $range
  objdump -d -Mintel --start-address=0x$1 --stop-address=0x$2 "$elf"
done
readelf -rW "$elf" | grep -E '64df498|64df480|64df590|64df588|64df4a0|64e9230|64df508|64df568|64ee178'
```

[replay.sh](replay.sh) builds the locked dependencies of
`src/node115-risk-spot-keyed-refresh` offline for tikv-jemallocator and
reuses the MIT [clamp](../RE-004-i3908-qtys-finite-clamp-scale/harness/hl_num.rs)
and [gate](../RE-004-interest-limit-115/gate.rs). In an ignored temporary
directory it redirects the stable sort to [sort.rs](sort.rs) and appends
[view.rs](view.rs). The compiler uses opt-level 3, overflow checks on,
one unit for each rlib and 16 with ThinLTO for the gate. The comparison
uses saved objects. Only Rust tests run. [offline.log](offline.log)
records versions, input hashes, test output and both comparisons from
initial generation with `bash "$p/replay.sh" --write`. Default replay
checks both builds against [records.json](records.json).

## Observations

Addresses are ELF VAs with exclusive ends. The .text file offset is
VA minus 0x1000. At 0x447abd3 the gate passes a range of 16-byte rows to
[0x3dc86b0,0x3dc87d4). At 0x447abe2 it passes the copy to
[0x3cc57c0,0x3cc5978). The result is the input at 0x447abef to
0x44810d0 through slot 0x64eaac0.

The comparison at 0x3cc57e3 bypasses sorting below two rows. At 0x3cc582d
the length comparison against 21 separates insertion sort at 0x3cc5847
from the call at 0x3cc5937 through 0x64e9230. That slot resolves to
0x36f0b40. The equal-key path after 0x3cc5861 retains the later value.
0x3cc58e3 compares the resulting count with 64. The smaller representation
takes the deque shrink call at 0x3cc580b. Above 64 the consuming tree
collection call at 0x3cc590d goes to 0x387c5a0.

## Reconstruction and controls

The earlier clone omitted the final return pointer copy. Taking its
function value preserves that ABI. The earlier sort used a direct call
for driftsort. Instantiating the same stable sort in a separate crate
keeps insertion sort local and produces the indirect call for driftsort.
These choices describe the experiment. The original crate graph is unknown.

[check_map.py](check_map.py) checks the unchanged caller object and
places all its RELA fields. It follows the actual symbols from the two
calls, then the builder's references to shrink and insertion sort.
LLVM emitted two insertion-sort symbols at the same section offset.
The check requires the referenced symbol to span the entire section.
Each support symbol covers the full target FDE. Only declared four-byte
displacements vary. The verifier checks relocation kinds, addends, roles,
machine operands and resolved destinations, then requires every placed
byte to agree. It checks the frame programs excluding pointer placement,
personality address and trailing padding, plus exact LSDA bytes when present.

| Support VA | Raw equal | Fields | Placed equal | Masked matches | LSDA bytes | Mutations rejected |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 0x3dc86b0 | 276/292 | 4 | 292/292 | 1 | 0 | 296 |
| 0x3cc57c0 | 418/440 | 6 | 440/440 | 1 | 28 | 446 |
| 0x436ca00 | 118/118 | 0 | 118/118 | 9 | 0 | 118 |
| 0x4563240 | 302/334 | 8 | 334/334 | 14 | 20 | 342 |

Each byte was flipped separately and each destination shifted by one.
Nine tests include the six caller cases, independent copy ownership,
72 input-count and key-count combinations around the sort and storage
cutovers, and descending prices on repeated extreme keys. The tests
check the Rust interpretation. They do not execute the captured node.

## Remaining gaps

The tree collector measures 374 versus 375 bytes and driftsort 295
versus 268. Neither qualifies. The allocator, shrink guard at 0x451fef0,
dynamic memory routines, error paths beyond the calls, fold, filter
and clearing implementations remain outside this comparison. Whole
component identity remains open. Can a separate sort instantiation also
reproduce the collector's internal sorting call and its unwind behavior?
