# RE-009 #3923 · How does 0x24578e0 visit the tag-two payload?

ABCI, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference d99a5fc8e4. All addresses are ELF VAs. Static non-UI work.

## Observations

The [enum visitor](../RE-002-node115-elf-root-enums/README.md) at
0x2457d10 is the first method of descriptor 0x6451938 (216/8).
For dword tag 2 it passes receiver +8 and child zero at 0x2457db7.
The call reaches FDE 0xd10a10, [0x24578e0,0x2457a45), previously
uncompared. This visitor requires a list of two slots. It returns 1
on a leaf, 3 for a wrong count and propagates the first non-4 status.

* At 0x2457921 it lazily constructs the first child with 0x2607560.
  The call at 0x245793d visits it with 0x26075e0. This pair also
  occurs in descriptor 0x6433a08 (184/8). The nine receiver offsets
  in visit order are 152, 0, 160, 16, 72, 161, 88, 178 and 144.
* The second slot at +24 gets three empty slots when missing. The
  three inputs to 0x26304c0 at 0x2457a26 use offsets 192, 184 and 193
  with descriptors 0x6430458, 0x64302f0 and 0x6430480. The first and
  second have the same methods as the third and ninth inputs above.
  The last byte has its own methods. This distinction survives the
  identical 1/1 headers of both byte fields.

## Implementation and evidence

[pair.rs](pair.rs) models a pair of groups. Removing the inlining
restriction from a temporary copy of the MIT [group source](../RE-002-node115-elf-root-groups/groups.rs)
allows the outer two-slot loop to specialize. Three codegen units in
the initial probe produced 354 bytes with no receiver setup for the
constructor. Four units and a separate inner module preserve the
receiver argument. Both constructors use capacity followed by pushes,
so allocation failure goes to raw_vec::handle_error. A vec! literal
gave the same size but a different error symbol and was rejected.

| FDE | Function | Raw equal | Equal outside RELA | Placed | Hits / equal-size FDEs |
|---|---|---:|---:|---:|---:|
| 0x24578e0 | Pair | 328 | 325/325 | 357 | 2/124 |
| 0x2607560 | Nine-slot constructor | 106 | 106/106 | 114 | 10/2392 |
| 0x26075e0 | Nine-field visitor | 432 | 431/431 | 471 | 3/91 |
| 0x26304c0 | Three-child helper | 458 | 458/458 | 458 | 3/51 |
| 0x262f860 | Nine-child helper | 1312 | 1312/1312 | 1312 | 2/5 |

Only 0x24578e0 receives new credit. The other match 0x5aad4c0 calls
0x5207140, 0x52071c0 and 0x4e1bea0 with different descriptors.
[census.json](census.json) records this exclusion and the bindings
for all 20 four-byte RELA fields with addend -4. PC32 binds descriptor
headers and slots, PLT32 binds the actual function symbols, and
GOTPCREL binds 0x64df480 and 0x64df498 to 0x6355830 and 0x141e264.
[bodies.bin](bodies.bin) contains the unplaced functions in table order.
Two builds agree. CIE, LSDA and CFA programs agree modulo trailing
CFA padding on 0x26304c0.

The verifier rejects a swapped one-byte descriptor using the field ID
passed by both object methods. Changing the tail order produces a
different 357-byte body. Other controls change each displacement, an
opcode and the unwind range. Rust tests cover wrong lengths, address
order, both failure boundaries, partially initialized output and reuse.

## Inferences and limits

The field types model size, alignment and drop presence. Names, original
types and the meaning of tag 2 are open. The object merges the two
owned-field destructors while the target has distinct drop addresses.
No leaf, destructor, allocator, complete enum or whole-ELF identity
is claimed. No gate change. Next identify the two owned-field types
by following their distinct visit and drop pairs.

## Reproduce

Run at the repository root. [offline.log](offline.log) records the
versions and options. Only the independently authored tests execute.

```sh
d=research/work-items/RE-009-node115-abci-nested-pair
mkdir -p work
sha256sum artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x24578e0 --stop-address=0x2457a45 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2457d10 --stop-address=0x2457ec4 artifacts/node/115/hl-node
bash "$d/run.sh" > work/nested-pair.log
diff -u "$d/offline.log" work/nested-pair.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Initial generation used run.sh --write, register.sh and make catalogue.
Replay permits consistent changes to compiler-generated symbol hashes.
