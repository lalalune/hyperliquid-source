# RE-001 #3906 · Foundation literal loads and switch tables

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison on main `a2c15cea450`. Which uncovered read-only
references can the Rust objects already collected for Foundation explain?

[Inputs](inputs.json) identify 21 compiler bodies, relocation records and
59 PC32 sites. Replay checks their digests, #115 FDE and inventory bounds,
and compares code under the original relocation masks. Each selected site
must be the zero four-byte RIP displacement at the end of a decoded compiler
instruction. The signed linked displacement must yield the recorded address.
The target supplies placement. Compiler records supply all comparison bytes.

| Reconstructed data | Disjoint windows | Bytes |
|---|---:|---:|
| Constants and strings | 42 | 818 |
| Switch tables, 122 signed entries | 14 | 488 |
| Total | 56 | 1,306 |

Two users share 0x453040. The [EVM RPC list](../RE-002-i3922-evm-rpc-list-data-1226/)
already registers those 16 bytes on main at `3a2ab957b18`. Replay verifies
the shared extent and digest. At 0x4598a0 the 0.32 constant loaded by
0x4da7e20 also occurs as the final eight bytes of the [Info API
struct](../RE-015-node115-agy-infoapi-data-closure/) at 0x459898 on
`adeb079f570`. Replay checks the full struct digest and the f64 slice.
The Foundation shard adds 54 windows and 1,282 bytes. Three loads by 0x15ec360 cover the 43 bytes at
0x46a374 at offsets 0, 16 and 27. The last two loads overlap by five bytes.
Replay verifies the source suffixes and coalesces matching ranges. Together
the 59 sites account for 58 distinct referenced addresses.

Each switch entry encodes the function start plus the compiler block offset
minus the table base. Every block must start on a decoded instruction in
the same body. For 0x1585050 and 0x15a0890 the compiler record exposes
suffixes of 12, 8 and 4 entries at addends −4, 12 and 28. Replay checks
that rebasing adjacent suffixes by 16 bytes gives identical remaining
entries. The three four-entry tables per function start at 0x467d2c,
0x467d3c, 0x467d4c and 0x468634, 0x468644, 0x468654 respectively.

## Offline replay

```sh
p=research/work-items/RE-001-i3906-foundation-rodata-operands
python3 -B "$p/replay.py" | diff -u "$p/offline.log" -
python3 -B -m unittest -v tests/test_foundation_rodata_operands_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[Records](records.json) retain the linked instructions and original block
offsets. Replay compares the full constructed buffer to #115 .rodata before
checking placed.bin, the records and the data registry shard. [Controls](controls.log)
exercise bad hashes, changed RIP destinations, shifted table bases, invalid
block offsets in all 122 slots and incompatible overlaps. [Offline output](offline.log)
records the buffer digest. These are comparisons at observed placements.
Independent linker layout, object ownership, other data references, call
targets and full component identity remain open.
