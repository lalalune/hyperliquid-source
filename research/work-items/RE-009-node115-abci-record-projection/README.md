# RE-009 #3923 · Who supplies the three records to 0x39168d0?

ABCI, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference d99a5fc8e4 plus the [triple packet](../RE-009-node115-abci-root-triple/README.md).
Static non-UI work. All coordinates are ELF VAs.

## Observations

The 15-child visitor 0x2a1ac50 references descriptor 0x64452b8 at
0x2a1ac66 for its first field. Its header specifies drop 0x29ed6a0
and layout 6976/8. The slots bind 0x282bd80 and 0x282bd30.

FDE 0xd59398 covers [0x282bd80,0x282beda). Calls at 0x282bde5,
0x282bdfc and 0x282be13 copy 2064 bytes each from offsets 0xf8,
0xa00 and 0x1308. All use the memcpy import at 0x64df508. A fourth
copy at 0x282be26 moves the 6192 contiguous bytes after a tag word
set to 1 at 0x282be29. With two output slots the visitor proceeds
in this order, stopping at the first non-4 result.

1. It initializes the first slot if needed using 0x22a0cf0. At
   0x282be86 it passes the temporary to 0x22a0e80. The tag-one path
   passes the payload to 0x39168d0 through 0x64e4d50 and visits the
   constant one. The alternate path visits only zero.
2. It uses 0x2d4fbc0 for an empty second slot. At 0x282bec4 it
   passes receiver +0x1b20 to 0x2d4fc80. This is the only site in
   the [direct map census](../RE-009-i3923-abci-root-maps-wave2-115/README.md).

## Implementation and evidence

[record.rs](record.rs) models a stride of 2312 bytes, retaining
the last 2064 bytes of each record. A temporary copy of the MIT group
source allows inlining. The option wrapper originally used direct
calls for the leaf adapters and produced 269 bytes. Inlining those
adapters exposes the external calls and yields the observed 274 bytes.

| Entry | Raw equal | Equal outside RELA | Placed | Matches / equal-length FDEs |
|---|---:|---:|---:|---:|
| 0x282bd80 | 328 | 326/326 | 346 | 2/187 |
| 0x22a0e80 | 238 | 238/238 | 274 | 8/86 |
| 0x2d4fbc0 | 73 | 73/73 | 81 | 85/227 |
| 0x22a0cf0 | 69 | 69/69 | 77 | 160/244 |

Only 0x282bd80 is new. The 346-byte copy at 0x5209100 reaches
0x4d3e890 and 0x4da08e0 instead. [census.json](census.json) retains
its edges, the parent, comparison results and all 18 four-byte RELA
fields with addend -4. The verifier checks the object symbols, PC32
marker contents, GOTPCREL slots and PLT32 destinations. CIE, CFA
programs and LSDA agree. [bodies.bin](bodies.bin) contains unplaced
functions in table order. Two builds agree. Separate checks replay
the prior compiled triple and the 951-byte map with its 16 edges.

Exchanging the first two records changes the 346-byte body. Other
controls reject opcode corruption, altered destinations and short frames.
Rust tests check both marker values, order, early failure, output
length, reuse and the trailing field address at two optimization levels.

## Inferences and limits

Record boundaries describe the copy pattern. The skipped bytes,
the meanings of both trailing words and the source types remain open.
The map and triple are external boundaries in this build. The model
does not recover the destructor, allocation implementation, complete
15-child parent or whole ELF. No gate change. Next compare the parent
loop and the preceding descriptor that feeds it.

## Reproduce

Run from the repository root. [offline.log](offline.log) records
versions and options. Only independently built tests execute.

```sh
d=research/work-items/RE-009-node115-abci-record-projection
mkdir -p work
sha256sum artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x282bd80 --stop-address=0x282beda artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x22a0e80 --stop-address=0x22a0f92 artifacts/node/115/hl-node
bash "$d/run.sh" > work/record.log
diff -u "$d/offline.log" work/record.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Initial generation used run.sh --write, register.sh and make catalogue.
Replay permits consistent changes to compiler-generated symbol hashes.
