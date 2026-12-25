# RE-004 #3908: row of an overlaid map, second part or default

Component `assets`, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
Bounded question: can the complete FDEs `0x2b92a50..0x2b92be6` and `0x3703f00..0x3704061` be rebuilt from
independent Rust? No gate changes.

Only `0x3703f00` is registered from this packet. [RE-004-node115-dual-l1map-row176-lookup-2b92a50](../RE-004-node115-dual-l1map-row176-lookup-2b92a50/README.md)
reached main first with `0x2b92a50`; the rebuild here is a second, independent one and adds no coverage.

## Result

Two first-party FDEs, 406 + 353 = 759 B, with no difference outside relocation fields (395 and 327 B raw-equal).
All 3 + 7 relocation fields refer to the expected destination.

## Observed

- `0x2b92a50(out, rows, id)`: looks up a 64-bit key in a two-form map at `rows`, whose values are 0xb0 bytes. If the key
  is missing, it looks in a second map of the same layout through the pointer at `rows + 0x20`. The result is a
  reference, or error byte 9. The two ring searches are separate functions (`0x24cb0a0`, `0x4556410`). The first tree
  search is inlined, the second is the call to `0x35bf460`. The only direct caller is `0x296a390`.
- `0x3703f00(out, found, default)`: `found` is 64 bytes, a map with 24-byte rows and an optional map with 32-byte rows.
  If present, its second half is returned, and its first half and the default are dropped. Otherwise the default is
  returned. The only direct caller is `0x36961e0`.

## Source shape

- The small form is declared first in the map enum. With the tree form first, the drop of the default tests for "absent"
  before the tree form, and `0x3703f00` differs.
- The second lookup is a function of another module that returns the whole `Result`. It is inlined at link time, so the
  two "found" exits stay apart. Its tree search lies one call deeper than the first and is not imported.
- The second half is taken by a function in another module. This gives the node's stack copy of the pair.

## Inferred or unknown

All names are inferences. What the rows and error 9 mean is unknown. The key and value types of the dropped maps are
stand-ins: only sizes and offsets are observed. The ring searches are stand-ins and are not compared here, and exception
tables are not compared.

## Reproduce

From the repository root, with rustc 1.95.0 and Python 3:

```sh
bash research/work-items/RE-004-i3908-map-row-helpers/replay.sh   # two clean builds and unit tests
python3 research/work-items/RE-004-i3908-map-row-helpers/census.py --verify
python3 -m unittest tests.test_assets_i3908_map_row_helpers_115
```

[offline.log](offline.log) is the replay output. The build uses only the standard library. The test flips one bit outside
and inside the relocation fields as negative controls. The captured node was only read, never executed. MIT.
